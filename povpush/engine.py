"""Loads use-case packs, renders variables, and applies / plans / cleans up objects."""

from __future__ import annotations

import copy
import datetime as dt
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .clients import (ALL_PAB_KINDS, CLEANUP_ORDER, PAB_APP_KIND, PAB_KINDS, SCM_KINDS, ApiError,
                      PabClient, ScmClient)

REF_PREFIX = "@app:"  # in Prisma Browser rule bodies, "@app:<custom app name>" is replaced by its ID

VAR_RE = re.compile(r"\$\{([A-Za-z0-9_]+)\}")
OMIT = "__omit__"  # a value that renders to this is dropped from the payload


# --------------------------------------------------------------------------- use-case loading
@dataclass
class UseCase:
    key: str
    title: str
    description: str
    path: Path
    depends_on: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    variables: dict[str, Any] = field(default_factory=dict)
    requires: list[dict] = field(default_factory=list)
    objects: list[dict] = field(default_factory=list)
    demo: list[dict] = field(default_factory=list)


def load_usecases(directory: Path) -> dict[str, UseCase]:
    cases: dict[str, UseCase] = {}
    for p in sorted(directory.glob("*.yaml")):
        raw = yaml.safe_load(p.read_text()) or {}
        key = raw.get("key") or p.stem
        cases[key] = UseCase(
            key=key,
            title=raw.get("title", key),
            description=(raw.get("description") or "").strip(),
            path=p,
            depends_on=raw.get("depends_on", []) or [],
            prerequisites=raw.get("prerequisites", []) or [],
            variables=raw.get("variables", {}) or {},
            requires=raw.get("requires", []) or [],
            objects=raw.get("objects", []) or [],
            demo=raw.get("demo", []) or [],
        )
    return cases


def resolve_order(selected: list[str], cases: dict[str, UseCase], with_deps: bool = True) -> list[str]:
    if selected == ["all"]:
        selected = list(cases)
    unknown = [s for s in selected if s not in cases]
    if unknown:
        raise SystemExit(f"Unknown use case(s): {', '.join(unknown)}. Run 'list' to see options.")
    order: list[str] = []

    def visit(k: str, stack: tuple = ()):
        if k in order:
            return
        if k in stack:
            raise SystemExit(f"Circular depends_on involving {k}")
        if with_deps:
            for d in cases[k].depends_on:
                visit(d, stack + (k,))
        order.append(k)

    for s in selected:
        visit(s)
    return order


# --------------------------------------------------------------------------- variables
def render(value: Any, variables: dict[str, Any]) -> Any:
    """Recursively substitute ${var}. A string that is exactly '${var}' takes the var's raw type
    (so a list variable expands into a list)."""
    if isinstance(value, str):
        m = VAR_RE.fullmatch(value.strip())
        if m and m.group(1) in variables:
            return copy.deepcopy(variables[m.group(1)])

        def sub(mm):
            k = mm.group(1)
            if k not in variables:
                raise KeyError(f"Undefined variable ${{{k}}}")
            v = variables[k]
            return ",".join(map(str, v)) if isinstance(v, list) else str(v)

        return VAR_RE.sub(sub, value)
    if isinstance(value, list):
        out = []
        for v in value:
            r = render(v, variables)
            if r == OMIT:
                continue
            # flatten list variables used inside lists: [ "${groups}", "x" ]
            if isinstance(v, str) and VAR_RE.fullmatch(v.strip()) and isinstance(r, list):
                out.extend(r)
            else:
                out.append(r)
        return out
    if isinstance(value, dict):
        out_d = {}
        for k, v in value.items():
            r = render(v, variables)
            if r != OMIT:
                out_d[k] = r
        return out_d
    return value


def merged_variables(order: list[str], cases: dict[str, UseCase], overrides: dict[str, Any]) -> dict:
    vars_: dict[str, Any] = {"prefix": "POV"}
    for k in order:
        vars_.update(cases[k].variables)
    vars_.update(overrides)
    # allow variables to reference other variables (one pass is enough for simple chains)
    for _ in range(3):
        vars_ = {k: render(v, vars_) if isinstance(v, (str, list, dict)) else v for k, v in vars_.items()}
    return vars_


def is_enabled(obj: dict, variables: dict) -> bool:
    cond = obj.get("when")
    if cond is None:
        return True
    neg = cond.startswith("!")
    name = cond.lstrip("!")
    val = variables.get(name)
    truthy = bool(val) and str(val).lower() not in ("false", "no", "0", "none")
    return not truthy if neg else truthy


@dataclass
class Planned:
    usecase: str
    kind: str
    name: str
    body: dict
    optional: bool = False
    order: int = 500

    @property
    def is_pab(self) -> bool:
        return self.kind in ALL_PAB_KINDS

    @property
    def is_rule(self) -> bool:
        return self.kind in SCM_KINDS and SCM_KINDS[self.kind][1]


def build_plan(order: list[str], cases: dict[str, UseCase], variables: dict,
               allowed_kinds: set[str] | None = None, ignore_when: bool = False) -> list[Planned]:
    plan: list[Planned] = []
    seen: set[tuple[str, str]] = set()
    for key in order:
        for raw in cases[key].objects:
            if not ignore_when and not is_enabled(raw, variables):
                continue
            kind = raw["kind"]
            if kind not in SCM_KINDS and kind not in ALL_PAB_KINDS:
                raise SystemExit(f"{cases[key].path.name}: unsupported kind '{kind}'")
            if allowed_kinds is not None and kind not in allowed_kinds:
                raise SystemExit(f"{cases[key].path.name}: kind '{kind}' belongs to the other product's tool")
            try:
                body = render(raw["body"], variables)
            except KeyError:
                if ignore_when:
                    continue
                raise
            name = body["name"]
            if (kind, name) in seen:
                continue
            seen.add((kind, name))
            plan.append(Planned(key, kind, name, body, bool(raw.get("optional", False)),
                                int(raw.get("order", 500))))
    # objects first (in pack order), then SCM rules by order weight, then Prisma Browser rules
    objs = [p for p in plan if not p.is_rule and not p.is_pab]
    rules = sorted((p for p in plan if p.is_rule), key=lambda p: p.order)  # stable sort
    apps = [p for p in plan if p.kind == PAB_APP_KIND]
    ptype_rank = {k: i for i, k in enumerate(PAB_KINDS)}
    pab = sorted((p for p in plan if p.kind in PAB_KINDS), key=lambda p: (ptype_rank[p.kind], p.order))
    return objs + rules + apps + pab


def _referenced_strings(value: Any, out: set[str]) -> set[str]:
    if isinstance(value, str):
        out.add(value[len(REF_PREFIX):] if value.startswith(REF_PREFIX) else value)
    elif isinstance(value, list):
        for v in value:
            _referenced_strings(v, out)
    elif isinstance(value, dict):
        for k, v in value.items():
            if k not in ("name", "description"):
                _referenced_strings(v, out)
    return out


def select_items(plan: list[Planned], patterns: list[str], with_deps: bool = True
                 ) -> tuple[list[Planned], set[str], list[str]]:
    """Keep only plan items whose name matches one of `patterns` (case-insensitive, * and ? wildcards).
    With with_deps, also keep every plan item the kept ones reference (profile groups, URL profiles,
    categories, tags, demo apps...), transitively. Returns (subset in plan order, names added as
    dependencies, patterns that matched nothing)."""
    import fnmatch
    pats = [p.strip().lower() for p in patterns if p.strip()]
    chosen: set[int] = set()
    unmatched = []
    for pat in pats:
        hits = {i for i, p in enumerate(plan) if fnmatch.fnmatchcase(p.name.lower(), pat)}
        if not hits:
            unmatched.append(pat)
        chosen |= hits
    auto: set[int] = set()
    if with_deps:
        by_name: dict[str, list[int]] = {}
        for i, p in enumerate(plan):
            by_name.setdefault(p.name, []).append(i)
        stack = list(chosen)
        while stack:
            i = stack.pop()
            for ref in _referenced_strings(plan[i].body, set()):
                for j in by_name.get(ref, []):
                    if j != i and j not in chosen and j not in auto:
                        auto.add(j)
                        stack.append(j)
    keep = chosen | auto
    return [p for i, p in enumerate(plan) if i in keep], {plan[i].name for i in auto}, unmatched


# --------------------------------------------------------------------------- results
@dataclass
class Result:
    usecase: str
    kind: str
    name: str
    action: str  # created | exists | updated | deleted | absent | skipped | failed | would-create
    detail: str = ""
    obj_id: str = ""


class Runner:
    def __init__(self, scm: ScmClient | None, pab: PabClient | None, folder: str, position: str = "pre",
                 update: bool = False, continue_on_error: bool = True):
        self.scm = scm
        self.pab = pab
        self.folder = folder
        self.position = position
        self.update = update
        self.continue_on_error = continue_on_error
        self.results: list[Result] = []
        self.refs: dict[str, str] = {}  # custom app name -> id

    def _log(self, r: Result):
        self.results.append(r)
        icon = {"created": "+", "updated": "~", "exists": "=", "deleted": "-", "absent": " ",
                "skipped": ".", "failed": "!", "would-create": "?"}.get(r.action, " ")
        line = f"  [{icon}] {r.kind:<22} {r.name:<45} {r.action}"
        if r.detail:
            line += f"  ({r.detail})"
        print(line)

    # ---- preflight
    def preflight(self, order: list[str], cases: dict[str, UseCase], variables: dict) -> list[str]:
        warnings = []
        for key in order:
            for req in cases[key].requires:
                if not is_enabled(req, variables):
                    continue
                kind = req["kind"]
                names = render(req["name"], variables)
                folder = req.get("folder", self.folder)
                for name in (names if isinstance(names, list) else [names]):
                    try:
                        found = self.scm.find(kind, name, folder, self.position)
                        if not found and folder != "Shared":
                            found = self.scm.find(kind, name, "Shared", self.position)
                    except ApiError as e:
                        found, err = None, str(e)
                    else:
                        err = ""
                    if not found:
                        msg = (f"[{key}] referenced {kind} '{name}' not found in '{folder}'/Shared"
                               f"{' - ' + err if err else ''}. {req.get('hint', '')}").strip()
                        warnings.append(msg)
        return warnings

    # ---- apply
    def apply(self, plan: list[Planned]) -> dict[str, list[str]]:
        rule_ids: dict[str, list[str]] = {}
        for p in plan:
            try:
                if p.is_pab:
                    self._apply_pab(p)
                else:
                    obj_id = self._apply_scm(p)
                    if p.is_rule and obj_id:
                        rule_ids.setdefault(p.kind, []).append(obj_id)
            except ApiError as e:
                self._log(Result(p.usecase, p.kind, p.name, "failed", str(e)))
                if not self.continue_on_error and not p.optional:
                    raise
        return rule_ids

    def _apply_scm(self, p: Planned) -> str:
        existing = self.scm.find(p.kind, p.name, self.folder, self.position)
        if existing:
            oid = existing.get("id", "")
            if self.update:
                self.scm.update(p.kind, oid, p.body, self.position)
                self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=oid))
            else:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=oid))
            return oid
        created = self.scm.create(p.kind, p.body, self.folder, self.position)
        oid = created.get("id", "")
        self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=oid))
        return oid

    def resolve_refs(self, value: Any) -> Any:
        if isinstance(value, str) and value.startswith(REF_PREFIX):
            name = value[len(REF_PREFIX):]
            if name not in self.refs:
                found = self.pab.find_app(name)
                if not found:
                    raise ApiError(0, f"referenced custom app '{name}' does not exist")
                self.refs[name] = found["id"]
            return self.refs[name]
        if isinstance(value, list):
            return [self.resolve_refs(v) for v in value]
        if isinstance(value, dict):
            return {k: self.resolve_refs(v) for k, v in value.items()}
        return value

    def _apply_pab_app(self, p: Planned):
        existing = self.pab.find_app(p.name)
        if existing:
            oid = existing.get("id", "")
            if self.update:
                self.pab.update_app(oid, p.body)
                self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=oid))
            else:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=oid))
        else:
            oid = self.pab.create_app(p.body).get("id", "")
            self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=oid))
        self.refs[p.name] = oid

    def _apply_pab(self, p: Planned):
        if not self.pab:
            self._log(Result(p.usecase, p.kind, p.name, "skipped", "Prisma Browser client disabled"))
            return
        if p.kind == PAB_APP_KIND:
            return self._apply_pab_app(p)
        p = Planned(p.usecase, p.kind, p.name, self.resolve_refs(p.body), p.optional, p.order)
        existing = self.pab.find(p.kind, p.name)
        if existing:
            oid = existing.get("id", "")
            if self.update:
                body = {k: v for k, v in p.body.items() if k != "name"}
                self.pab.update(p.kind, oid, body)
                self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=oid))
            else:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=oid))
            return
        created = self.pab.create(p.kind, p.body)
        self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=created.get("id", "")))

    def existing_rule_ids(self, plan: list[Planned]) -> dict[str, list[str]]:
        """IDs of the plan's SCM rules that exist on the tenant, in plan order (for re-ordering after a
        partial push, so every POV rule ends up in the intended sequence)."""
        out: dict[str, list[str]] = {}
        for p in plan:
            if not p.is_rule:
                continue
            try:
                ex = self.scm.find(p.kind, p.name, self.folder, self.position)
            except ApiError:
                ex = None
            if ex and ex.get("id"):
                out.setdefault(p.kind, []).append(ex["id"])
        return out

    def move_rules_to_top(self, rule_ids: dict[str, list[str]]):
        """Move rules to the top of the pre-rulebase, preserving the order they appear in the packs."""
        for kind, ids in rule_ids.items():
            for oid in reversed(ids):
                try:
                    self.scm.move_rule(kind, oid, "top", self.position)
                except ApiError as e:
                    print(f"  [!] could not move {kind} {oid} to top: {e}")
            print(f"  moved {len(ids)} {kind}(s) to top of {self.position}-rulebase in '{self.folder}'")

    # ---- cleanup
    def cleanup(self, plan: list[Planned]):
        rank = {k: i for i, k in enumerate(CLEANUP_ORDER)}
        for p in sorted(plan, key=lambda x: rank.get(x.kind, 99)):
            try:
                if p.is_pab:
                    if not self.pab:
                        continue
                    if p.kind == PAB_APP_KIND:
                        existing = self.pab.find_app(p.name)
                        if existing:
                            self.pab.delete_app(existing["id"])
                    else:
                        existing = self.pab.find(p.kind, p.name)
                        if existing:
                            self.pab.delete(p.kind, existing["id"])
                else:
                    existing = self.scm.find(p.kind, p.name, self.folder, self.position)
                    if existing:
                        self.scm.delete(p.kind, existing["id"])
                self._log(Result(p.usecase, p.kind, p.name, "deleted" if existing else "absent"))
            except ApiError as e:
                self._log(Result(p.usecase, p.kind, p.name, "failed", str(e)))

    def summary(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in self.results:
            out[r.action] = out.get(r.action, 0) + 1
        return out


# --------------------------------------------------------------------------- run report
def write_report(path: Path, tenant: str, folder: str, order: list[str], cases: dict[str, UseCase],
                 variables: dict, results: list[Result], warnings: list[str], push_info: str) -> Path:
    ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [f"# POV policy push - {tenant}", "", f"- Run: {ts}", f"- Folder: {folder}",
             f"- Use cases: {', '.join(order)}", f"- Push: {push_info}", ""]
    if warnings:
        lines += ["## Preflight warnings", ""] + [f"- {w}" for w in warnings] + [""]
    lines += ["## Objects", "", "| Use case | Kind | Name | Result | Detail |", "|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r.usecase} | {r.kind} | {r.name} | {r.action} | {r.detail.replace('|', '/')} |")
    lines += ["", "## Demo script", ""]
    for key in order:
        uc = cases[key]
        if not uc.demo:
            continue
        lines += [f"### {uc.title}", ""]
        if uc.prerequisites:
            lines += ["Prerequisites:", ""] + [f"- {render(x, variables)}" for x in uc.prerequisites] + [""]
        for i, step in enumerate(uc.demo, 1):
            lines.append(f"{i}. **{render(step.get('show', ''), variables)}**")
            if step.get("how"):
                lines.append(f"   - How: {render(step['how'], variables)}")
            if step.get("expect"):
                lines.append(f"   - Expect: {render(step['expect'], variables)}")
            if step.get("where"):
                lines.append(f"   - Where to look: {render(step['where'], variables)}")
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))
    path.with_suffix(".json").write_text(json.dumps([r.__dict__ for r in results], indent=2))
    return path
