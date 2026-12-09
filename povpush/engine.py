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

from .clients import (ALL_PAB_KINDS, CLEANUP_ORDER, DLP_PROFILE_KIND, EDLP_KINDS, PAB_APP_KIND, PAB_APP_KINDS, PAB_DEVICE_GROUP_KIND, PAB_KINDS,
                      SCM_KINDS, ApiError,
                      EdlpClient, PabClient, ScmClient)

DLP_FALLBACK = "Sensitive Content"   # predefined Enterprise DLP profile used when ours cannot be created


def _swap_strings(value, mapping: dict):
    if isinstance(value, str):
        return mapping.get(value, value)
    if isinstance(value, list):
        return [_swap_strings(v, mapping) for v in value]
    if isinstance(value, dict):
        return {k: _swap_strings(v, mapping) for k, v in value.items()}
    return value


DLP_REF = "@dlp:"
DG_REF = "@devicegroup:"      # a Prisma Browser device group by name (rule key device_groups)    # in Prisma Browser rule bodies, "@dlp:<data profile name>" is replaced by the profile's ID
REF_PREFIX = "@app:"  # in Prisma Browser rule bodies, "@app:<custom app name>" is replaced by its ID

def _as_list(v) -> list:
    if v in (None, "", "__omit__"):
        return []
    return [str(x) for x in (v if isinstance(v, list) else [v]) if str(x).strip()]


_APP_ENTRY = re.compile(r"^\s*(.+?)\s*\(([^()]*)\)\s*$")


def parse_app_entry(entry: str) -> tuple[str, list[str]]:
    """'Mega (mega.nz, mega.io)' -> ('Mega', ['mega.nz', 'mega.io']); 'Dropbox' -> ('Dropbox', [])."""
    m = _APP_ENTRY.match(entry)
    if not m:
        return entry.strip(), []
    return m.group(1), [h.strip() for h in m.group(2).split(",") if h.strip()]


def _drop_wildcard_urls(body: dict) -> bool:
    """Remove *://*.host/* URL entries from a rule's applications; True if anything was removed."""
    changed = False
    for seg in (body.get("applications") or {}).values():
        sp = seg.get("specific") if isinstance(seg, dict) else None
        if not isinstance(sp, dict) or not sp.get("urls"):
            continue
        keep = [u for u in sp["urls"] if "://*." not in (u.get("url", "") if isinstance(u, dict) else str(u))]
        if len(keep) != len(sp["urls"]):
            changed = True
            if keep:
                sp["urls"] = keep
            else:
                sp.pop("urls")
    return changed


def host_covered(host: str, patterns: list[str]) -> bool:
    """Is a host matched by one of a catalog app's URL patterns (*://host/*, *://*.domain/*)?"""
    host = host.strip().lower().removeprefix("*.").strip("/")
    for p in patterns or []:
        h = str(p).lower().split("://", 1)[-1].split("/", 1)[0]
        if h == host or (h.startswith("*.") and (host == h[2:] or host.endswith("." + h[2:]))):
            return True
    return False


def target_labels(specific: dict) -> list[str]:
    """Readable list of what an applications.<segment>.specific block targets."""
    out = [str(x).replace(REF_PREFIX, "") if not isinstance(x, dict) else x.get("name", x.get("id", "?"))
           for x in specific.get("applicationIds") or []]
    out += [parse_app_entry(n)[0] + " (app)" for n in _as_list(specific.get("catalogApps"))]
    out += [f"{c} (category)" for c in _as_list(specific.get("webClassifications"))]
    out += _as_list(specific.get("sites")) + _as_list(specific.get("urls"))
    return out


def site_patterns(hosts: list[str]) -> list[str]:
    """'dlptest.com' -> ['*://dlptest.com/*', '*://*.dlptest.com/*']; full patterns pass through."""
    out = []
    for h in hosts:
        h = h.strip()
        if "://" in h:
            out.append(h)
            continue
        h = h.strip("/").removeprefix("*.")
        out += [f"*://{h}/*", f"*://*.{h}/*"]
    return out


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
    checklist: list[dict] = field(default_factory=list)   # steps with no public API: done by hand in SCM
    retired: list[dict] = field(default_factory=list)     # objects older versions created; cleanup still deletes them


def _expand_includes(objects: list, pack_path: Path) -> list:
    """`- include: ../shared/x.yaml` in a pack's objects is replaced by that file's objects (shared definitions)."""
    out = []
    for o in objects:
        if isinstance(o, dict) and set(o) == {"include"}:
            inc = (pack_path.parent / o["include"]).resolve()
            out += (yaml.safe_load(inc.read_text()) or {}).get("objects", []) or []
        else:
            out.append(o)
    return out


_PACK_CACHE: dict[str, tuple[tuple, dict]] = {}


def load_usecases(directory: Path) -> dict[str, UseCase]:
    """Packs of one product. Parsed YAML is cached and re-read only when a pack file (or a shared include)
    changes, so the GUI's live preview does not re-parse every pack on each keystroke; callers get a copy."""
    import copy
    files = sorted(directory.glob("*.yaml")) + sorted((directory.parent / "shared").glob("*.yaml"))
    sig = tuple((str(f), f.stat().st_mtime_ns, f.stat().st_size) for f in files)
    hit = _PACK_CACHE.get(str(directory))
    if hit and hit[0] == sig:
        return copy.deepcopy(hit[1])
    cases = _load_usecases(directory)
    _PACK_CACHE[str(directory)] = (sig, cases)
    return copy.deepcopy(cases)


def _load_usecases(directory: Path) -> dict[str, UseCase]:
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
            objects=_expand_includes(raw.get("objects", []) or [], p),
            demo=raw.get("demo", []) or [],
            checklist=raw.get("checklist", []) or [],
            retired=raw.get("retired", []) or [],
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


def tenant_prefix(tsg_id: Any) -> str:
    """Default name prefix: POV + last 3 characters of the TSG ID (e.g. TSG 1100487137 -> POV137), so names are
    unique to the tenant and can't collide with the customer's own objects. Plain POV when the TSG is unknown."""
    t = str(tsg_id or "").strip()
    return f"POV{t[-3:]}" if len(t) >= 3 and t not in ("?",) else "POV"


def merged_variables(order: list[str], cases: dict[str, UseCase], overrides: dict[str, Any],
                     tsg_id: Any = None) -> dict:
    vars_: dict[str, Any] = {"prefix": tenant_prefix(tsg_id)}
    for k in order:
        vars_.update(cases[k].variables)
    overrides = dict(overrides)
    if "pab_login_allowed_domains" in overrides:       # merged into pab_corp_email_domains (2.27.4)
        old = overrides.pop("pab_login_allowed_domains")
        overrides.setdefault("pab_corp_email_domains", old)
    vars_.update(overrides)
    # Prisma Browser rules are URL based: an old "<x>_apps" override ("Dropbox (dropbox.com)") still works -
    # its hosts are added to "<x>_urls"
    for k in [k for k in overrides if k.endswith("_apps") and k[:-5] + "_urls" in vars_]:
        hosts = [h for e in _as_list(overrides[k]) for h in (parse_app_entry(str(e))[1] or [])]
        urls = _as_list(vars_[k[:-5] + "_urls"])
        vars_[k[:-5] + "_urls"] = urls + [h for h in hosts if h not in urls]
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
    truthy = bool(val) and val != OMIT and str(val).lower() not in ("false", "no", "0", "none")
    return not truthy if neg else truthy


@dataclass
class Planned:
    usecase: str
    kind: str
    name: str
    body: dict
    optional: bool = False
    order: int = 500
    section: str = ""      # Prisma Browser rulebase section the rule is placed in (pack field `section`)

    @property
    def is_pab(self) -> bool:
        return self.kind in ALL_PAB_KINDS

    @property
    def is_edlp(self) -> bool:
        return self.kind in EDLP_KINDS

    @property
    def is_rule(self) -> bool:
        return self.kind in SCM_KINDS and SCM_KINDS[self.kind][1]


# Malware + live-page scanning on every Prisma Browser rule that lets traffic through (best practice: no
# separate scanning rule - first-match means a separate rule would never apply to apps other rules match).
DEFAULT_THREAT_CONTROLS = {
    "maliciousFileProtection": {"action": "enable", "detectionAction": "prevent", "provider": "advancedWildFire",
                                "scanDownloads": True, "scanUploads": True, "blockOnScanError": False},
    "livePageScanning": {"action": "enable"},
}


def _norm(o, in_list: bool = False):
    """Same value, one shape: the tenant echoes URLs as plain strings and user groups as {id, name}, while the tool
    sends {"url": ...} objects and plain IDs; empty lists and missing values count as the same."""
    if isinstance(o, dict):
        if in_list and isinstance(o.get("url"), str) and set(o) <= {"url", "type", "id"}:
            return _norm(o["url"])
        if in_list and "id" in o and set(o) <= {"id", "name", "email", "type"}:
            return str(o["id"])
        return {k: _norm(v) for k, v in o.items()}
    if isinstance(o, list):
        items = [_norm(v, True) for v in o]
        if items and all(isinstance(v, (str, int, float, bool)) for v in items):
            items = sorted(set(items), key=str)       # order of URLs, categories and IDs does not matter
        return items or None
    if isinstance(o, str) and _URLISH.match(o):
        return _canon_url(o)
    return o


_URLISH = re.compile(r"^((\*|https?)://)?[\w*-]+(\.[\w*-]+)+(:\d+)?(/\*?)?$")


def _canon_url(u: str) -> str:
    """'*://www.example.org/*', 'https://example.org/*' and 'example.org' all name the same site (the tenant stores
    private app URLs as https://host/* and drops a leading www.)."""
    u = re.sub(r"^(\*|https?)://", "", u)
    u = re.sub(r"/\*?$", "", u)
    return re.sub(r"^www\.", "", u)


def same_config(want, have) -> bool:
    """True when the tenant already holds everything `want` sets (shape differences ignored)."""
    return not _differs(_norm(want), _norm(have))


def _differs(want, have) -> bool:
    """True when `want` sets a value that `have` holds differently (extra keys on either side are ignored)."""
    if isinstance(want, dict):
        # keys the tenant does not echo back (for example firewall.anyVendor) are not counted as a difference
        return not isinstance(have, dict) or any(_differs(v, have[k]) for k, v in want.items() if k in have)
    if isinstance(want, list):
        return not isinstance(have, list) or len(want) != len(have) or any(_differs(a, b) for a, b in zip(want, have))
    return want != have and not (want in ("", None, []) and have in ("", None, []))


FIELD_LABEL = {"applications": "sites / apps", "scope": "users / device groups", "access": "action",
               "dataControls": "data controls", "controls": "controls", "tracking": "logging / evidence",
               "loginControls": "login controls", "dlp": "DLP profile", "description": "description", "mode": "mode",
               "action": "action", "device_groups": "device groups"}


def _urls(apps) -> list[str]:
    out = []
    def walk(o):
        if isinstance(o, dict):
            if isinstance(o.get("url"), str):
                out.append(o["url"])
            if isinstance(o.get("urls"), list):          # the tenant echoes URLs as plain strings
                out.extend(u for u in o["urls"] if isinstance(u, str))
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(apps)
    return out


def change_notes(want: dict, have: dict, keys: list[str]) -> list[str]:
    """Readable list of what differs: 'mode: active -> monitor', 'sites: + example.com, - example.org'."""
    notes = []
    for k in keys:
        w, h = want.get(k), have.get(k)
        if k == "mode":
            notes.append(f"mode: {h} -> {w}")
        elif k == "applications" and (_urls(w) or _urls(h)):
            host = lambda u: re.sub(r"^\*\.", "", _canon_url(u))
            wa, ha = {host(u) for u in _urls(w)}, {host(u) for u in _urls(h)}
            add, rem = sorted(wa - ha), sorted(ha - wa)
            notes.append("sites: " + ", ".join([f"+ {x}" for x in add] + [f"- {x}" for x in rem]) if add or rem
                         else "sites / apps")
        else:
            notes.append(FIELD_LABEL.get(k, k))
    return notes


def posture_text(body: dict) -> str:
    """'Windows 11 (build 22631+), firewall on' from a device group body."""
    a = body.get("attributes") or {}
    parts = []
    osv = a.get("osVersion") or {}
    if osv.get("enabled"):
        if (osv.get("windows") or {}).get("any"):
            parts.append("any Windows")
        for v in ((osv.get("windows") or {}).get("versions") or []):
            parts.append(f"Windows {v.get('major')}" + (f" (build {v['minBuildNumber']}+)" if v.get("minBuildNumber") else ""))
        if (osv.get("macOS") or {}).get("any"):
            parts.append("any macOS")
    if (a.get("firewall") or {}).get("enabled"):
        parts.append("firewall " + ("off" if a["firewall"].get("negate") else "on"))
    return ", ".join(parts) or "no attributes"


def apply_device_groups(body: dict) -> dict:
    """Pack key device_groups: ["@devicegroup:<name>", ...] -> scope.deviceGroups (resolved to IDs at push time).
    The rule then matches only devices in those groups (device posture)."""
    groups = body.get("device_groups")
    if groups is None:
        return body
    body = {k: v for k, v in body.items() if k != "device_groups"}
    if groups:
        scope = dict(body.get("scope") or {})
        scope["deviceGroups"] = {"isAny": False, "deviceGroups": list(groups)}
        body["scope"] = scope
    return body


def apply_rule_scope(body: dict, variables: dict) -> dict:
    """Users / user groups picked in the GUI. pab_rule_scopes: {rule name: {userGroups: [{id, name}],
    users: [{id, name}]}} per rule; pab_scope_default: the same shape for every rule without its own pick.
    {any: true} means all users (used to exempt one rule from the default). No pick keeps the pack scope."""
    picks = (variables.get("pab_rule_scopes") or {}).get(body.get("name"))
    if not isinstance(picks, dict):
        picks = variables.get("pab_scope_default")
    if not isinstance(picks, dict):
        return body
    ids = lambda xs: [str(x["id"] if isinstance(x, dict) else x) for x in xs or []]
    groups, users = ids(picks.get("userGroups")), ids(picks.get("users"))
    body = dict(body)
    scope = dict(body.get("scope") or {})
    if picks.get("any") or (not groups and not users):
        if not picks.get("any"):
            return body
        scope["users"] = {"isAny": True}
    else:
        scope["users"] = {"isAny": False, "userGroups": groups, "users": users}
    body["scope"] = scope
    return body


_ENFORCING = {"block", "readOnly", "prompt", "blockOnlyProtected", "useInPrismaBrowserOnly", "blockSpecific", "blockAll",
              "allowSpecificDomains"}
_ENFORCING_CONTROLS = {"readOnlyWebpage", "typingGuard"}   # enforce when their action is "enable"
_SCAN_KEYS = {"maliciousFileProtection", "livePageScanning"}


def _enforces(v) -> bool:
    if isinstance(v, dict):
        if any(isinstance(v.get(k), dict) and v[k].get("action") == "enable" for k in _ENFORCING_CONTROLS):
            return True
        return any(_enforces(x) for k, x in v.items() if k not in _SCAN_KEYS)
    if isinstance(v, list):
        return any(_enforces(x) for x in v)
    return isinstance(v, str) and v in _ENFORCING


def add_enhanced_logging(body: dict, variables: dict) -> dict:
    """Every Access & Data rule that blocks or warns (block / prompt action, or a blocking data control) logs
    with enhanced logging and screenshot evidence, so each POV event comes with proof. Opt out per rule with
    `enhanced_logging: false`; pab_evidence_type sets the evidence (default screenshots - the value the tenant
    stores when screenshots are chosen in the console). Rules with a DLP profile also keep the matched data snippet
    (pab_dlp_data_snippet, default true)."""
    body = dict(body)
    if not body.get("tracking"):
        body["tracking"] = {"logLevel": "on"}   # the API requires tracking on every Access & Data rule
    if not body.pop("enhanced_logging", True):
        return body
    if not ((body.get("access") or {}).get("action") in ("block", "prompt") or _enforces(body.get("dataControls"))
            or _enforces(body.get("loginControls"))):
        return body
    tracking = dict(body.get("tracking") or {})
    tracking["logLevel"] = "enhanced"
    ev = variables.get("pab_evidence_type", "screenshots")
    if ev and str(ev).lower() not in ("none", "false", "off"):
        tracking["evidenceType"] = ev
    snip = str(variables.get("pab_dlp_data_snippet", True)).lower() not in ("false", "no", "0")
    if snip and isinstance(body.get("dlp"), dict) and body["dlp"].get("profileId"):
        tracking["dataSnippet"] = True
    body["tracking"] = tracking
    return body


def extension_ids(body: dict) -> dict:
    """Packs list extension IDs as plain strings; the API wants [{"id": ...}]."""
    ext = ((body.get("controls") or {}).get("allowedOrBlockedExtensions") or {})
    if isinstance(ext.get("extensions"), list):
        ext["extensions"] = [e if isinstance(e, dict) else {"id": str(e)} for e in ext["extensions"] if str(e).strip()]
    return body


def add_genai_prompt_logging(body: dict, variables: dict) -> dict:
    """Rules marked `genai: true` collect the prompts users send to GenAI apps (tracking.shouldLogGenAiPrompt, with
    the genAIPrompt data control set to allow - how the console stores 'collect prompts'). pab_genai_prompt_logging
    (default true) turns it off everywhere."""
    body = dict(body)
    if not body.pop("genai", False):
        return body
    if str(variables.get("pab_genai_prompt_logging", True)).lower() in ("false", "no", "0", "off"):
        return body
    tracking = dict(body.get("tracking") or {})
    if tracking.get("logLevel") in (None, "off", "anonymized", "on"):
        tracking["logLevel"] = "enhanced"
    tracking["shouldLogGenAiPrompt"] = True
    body["tracking"] = tracking
    dc = dict(body.get("dataControls") or {})
    dc.setdefault("genAIPrompt", {"action": "allow"})
    body["dataControls"] = dc
    return body


def add_threat_scanning(body: dict, variables: dict) -> dict:
    """Add the threat controls to an allow / prompt Access & Data rule unless the rule sets them itself or opts
    out with `threat_scanning: false`. Turn off globally with pab_threat_scanning=false."""
    body = dict(body)
    opt = body.pop("threat_scanning", True)
    flag = str(variables.get("pab_threat_scanning", True)).lower() not in ("false", "no", "0")
    if not (opt and flag) or (body.get("access") or {}).get("action", "allow") == "block":
        return body
    if isinstance(body.get("dlp"), dict) and body["dlp"].get("profileId"):
        # the tenant rejects WildFire / live-page controls next to an Enterprise DLP profile ("data profile is
        # not compatible with one or more of the configured data controls"); these apps are still scanned by
        # the any-site rule, whose data controls Prisma Browser applies as well
        return body
    controls = variables.get("pab_threat_controls")
    controls = controls if isinstance(controls, dict) and controls else DEFAULT_THREAT_CONTROLS
    dc = dict(body.get("dataControls") or {})
    for k, v in controls.items():
        dc.setdefault(k, copy.deepcopy(v))
    body["dataControls"] = dc
    return body


def build_plan(order: list[str], cases: dict[str, UseCase], variables: dict,
               allowed_kinds: set[str] | None = None, ignore_when: bool = False) -> list[Planned]:
    plan: list[Planned] = []
    seen: set[tuple[str, str]] = set()
    for key in order:
        for raw in cases[key].objects:
            if not ignore_when and not is_enabled(raw, variables):
                continue
            kind = raw["kind"]
            if kind not in SCM_KINDS and kind not in ALL_PAB_KINDS and kind not in EDLP_KINDS:
                raise SystemExit(f"{cases[key].path.name}: unsupported kind '{kind}'")
            if allowed_kinds is not None and kind not in allowed_kinds:
                raise SystemExit(f"{cases[key].path.name}: kind '{kind}' belongs to the other product's tool")
            try:
                body = render(raw["body"], variables)
            except KeyError:
                if ignore_when:
                    continue
                raise
            if kind in PAB_KINDS:
                body = apply_rule_scope(body, variables)
                body = apply_device_groups(body)
            if kind == "pab_security_rule":
                body = extension_ids(body)
            if kind == "pab_access_rule":
                body = add_genai_prompt_logging(body, variables)
                body = add_enhanced_logging(body, variables)
                body = add_threat_scanning(body, variables)
            name = body["name"]
            if (kind, name) in seen:
                continue
            seen.add((kind, name))
            section = render(raw.get("section", ""), variables) if kind in PAB_KINDS else ""
            plan.append(Planned(key, kind, name, body, bool(raw.get("optional", False)),
                                int(raw.get("order", 500)), str(section or "")))
        if ignore_when:   # cleanup: also objects earlier toolkit versions created that the pack no longer defines
            for raw in cases[key].retired:
                if allowed_kinds is not None and raw["kind"] not in allowed_kinds:
                    continue
                name = render(raw["name"], variables)
                if (raw["kind"], name) not in seen:
                    seen.add((raw["kind"], name))
                    plan.append(Planned(key, raw["kind"], name, {"name": name}, True, 0))
    # objects first (in pack order), then SCM rules by order weight, then Prisma Browser rules
    objs = [p for p in plan if not p.is_rule and not p.is_pab and not p.is_edlp]
    rules = sorted((p for p in plan if p.is_rule), key=lambda p: p.order)  # stable sort
    dlp = [p for p in plan if p.kind == DLP_PROFILE_KIND]          # first: profile groups / rules use it
    apps = [p for p in plan if p.kind in PAB_APP_KINDS or p.kind == PAB_DEVICE_GROUP_KIND]
    ptype_rank = {k: i for i, k in enumerate(PAB_KINDS)}
    pab = sorted((p for p in plan if p.kind in PAB_KINDS), key=lambda p: (ptype_rank[p.kind], p.order))
    edlp = sorted((p for p in plan if p.is_edlp), key=lambda p: p.order)
    return dlp + objs + rules + apps + pab + edlp


def _referenced_strings(value: Any, out: set[str]) -> set[str]:
    if isinstance(value, str):
        out.add(value[len(REF_PREFIX):] if value.startswith(REF_PREFIX)
                else value[len(DLP_REF):] if value.startswith(DLP_REF)
                else value[len(DG_REF):] if value.startswith(DG_REF) else value)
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


# --------------------------------------------------------------------------- run-log wording
KIND_LABEL = {
    "tag": "Tag", "address": "Address", "address_group": "Address group", "application_group": "App group",
    "application_filter": "App filter", "hip_object": "HIP object", "hip_profile": "HIP profile",
    "url_category": "Custom URL category", "anti_spyware_profile": "Anti-spyware profile",
    "vulnerability_profile": "Vulnerability profile", "wildfire_av_profile": "WildFire/AV profile",
    "url_access_profile": "URL filtering profile", "file_blocking_profile": "File blocking profile",
    "dns_security_profile": "DNS security profile", "decryption_profile": "Decryption profile",
    "data_filtering_profile": "Data filtering profile", "profile_group": "Profile group",
    "security_rule": "Security rule", "decryption_rule": "Decryption rule",
    "pab_custom_app": "Demo app", "pab_private_app": "Private app", "pab_nonweb_app": "Remote (RDP/SSH) app",
    "pab_device_group": "Device group (posture)",
    "dlp_data_profile": "DLP data profile", "pab_signin_rule": "Sign-in rule", "pab_access_rule": "Access & Data rule",
    "pab_security_rule": "Browser Security rule", "pab_customization_rule": "Customization rule",
}
KIND_LABEL["edlp_policy"] = "Endpoint DLP rule"

RULEBASE_LABEL = {"pab_signin_rule": "Sign-in", "pab_access_rule": "Access & Data Control",
                  "pab_security_rule": "Browser Security", "pab_customization_rule": "Browser Customization"}


def _l(v) -> str:
    return ", ".join(map(str, v)) if isinstance(v, list) else str(v)


# --------------------------------------------------------------------------- Endpoint DLP body adapter
_EDLP_TYPE = {"peripheral_control": "PERIPHERAL_CONTROL", "data_in_motion": "DATA_IN_MOTION"}
_EDLP_PERIPH = {"usb": "USB", "printer": "PRINTER", "network_share": "NETWORK_SHARE"}


def edlp_body(b: dict) -> dict:
    """Pack body (toolkit terms) -> Enterprise DLP endpoint-policies body.

    The public API reference lists the paths but not the schema, so this mapping follows the SCM UI fields
    and is the single place to correct once a tenant shows the real shape ('inspect' command). A pack can
    bypass it entirely with an `api:` block that is sent as-is."""
    if isinstance(b.get("api"), dict):
        return {"name": b["name"], **b["api"]}
    users = b.get("users") or ["any"]
    scope = {"type": "ALL"} if users in (["any"], "any") else {"type": "SELECTED", "userGroups": users}
    out = {
        "name": b["name"],
        "description": b.get("description", ""),
        "enabled": bool(b.get("enabled", True)),
        "policyType": _EDLP_TYPE.get(b.get("rule_type", ""), str(b.get("rule_type", "")).upper()),
        "peripheralType": _EDLP_PERIPH.get(b.get("peripheral", ""), str(b.get("peripheral", "")).upper()),
        "action": str(b.get("action", "block")).upper(),
        "platforms": [str(x).upper() for x in (b.get("platforms") or ["windows", "macos"])],
        "userScope": scope,
    }
    if b.get("peripheral_groups"):
        out["peripheralGroups"] = b["peripheral_groups"]
    if b.get("data_profile_id"):
        out["dataProfileId"] = str(b["data_profile_id"])
    if b.get("notification"):
        out["endUserCoaching"] = {"enabled": True, "templateName": b["notification"]}
    return out


def describe(p: "Planned") -> str:
    """One line saying what an item does, for the run log."""
    b = p.body
    k = p.kind
    if k in PAB_KINDS and k != PAB_APP_KIND:
        su = (b.get("scope") or {}).get("users") or {}
        if su and not su.get("isAny", True):
            who = f"{len(su.get('userGroups') or [])} group(s), {len(su.get('users') or [])} user(s)"
            base = describe(Planned(p.usecase, p.kind, p.name, {**b, "scope": {}}, p.optional, p.order))
            return f"{base} | users: {who}"
    if k == "edlp_policy":
        what = {"peripheral_control": "peripheral control", "data_in_motion": "data in motion"}.get(
            b.get("rule_type"), b.get("rule_type", "?"))
        extra = f", data profile {b['data_profile_id']}" if b.get("data_profile_id") else ""
        note = f", notifies with '{b['notification']}'" if b.get("notification") else ""
        return (f"{what}: {b.get('action', '?')} {b.get('peripheral', '?')} for "
                f"{_l(b.get('users') or ['any'])} on {_l(b.get('platforms') or ['windows', 'macos'])}{extra}{note}")
    if k == "security_rule":
        prof = (b.get("profile_setting") or {}).get("group")
        return (f"{b.get('action', '?').upper()}  users {_l(b.get('source_user', ['any']))} -> "
                f"dest {_l(b.get('destination', ['any']))} | apps {_l(b.get('application', ['any']))} | "
                f"URL cat {_l(b.get('category', ['any']))}" + (f" | profiles {_l(prof)}" if prof else ""))
    if k == "decryption_rule":
        return f"{b.get('action', '?').upper()}  URL cat {_l(b.get('category', ['any']))} | profile {b.get('profile', '-')}"
    if k == "profile_group":
        parts = [f"{x}={_l(v)}" for x, v in b.items() if x not in ("name", "description")]
        return "bundles " + "; ".join(parts)
    if k == "url_access_profile":
        return " | ".join(f"{a} {len(b[a])} categories" for a in ("block", "continue", "alert", "allow") if b.get(a))
    if k == "url_category":
        return f"URL list: {_l(b.get('list', []))}"
    if k == "address":
        return f"IP {b.get('ip_netmask') or b.get('fqdn') or '?'}"
    if k == "address_group":
        return f"members {_l(b.get('static', []))}"
    if k == "tag":
        return f"colour {b.get('color', '-')}"
    if k == "pab_device_group":
        return f"{b.get('platform', '')}: {posture_text(b)}"
    if k == "pab_private_app":
        return f"URLs {_l(b.get('urls', []))}" + (f", CIDRs {_l(b['cidrs'])}" if b.get("cidrs") else "")
    if k == "pab_nonweb_app":
        return f"{str(b.get('protocol', '?')).upper()} to {b.get('address', '?')}:{b.get('port', '?')}"
    if k == "dlp_data_profile":
        return "detects " + "; ".join(b.get("advance_data_patterns_rule_request") or []) if b.get(
            "advance_data_patterns_rule_request") else "Enterprise DLP data profile"
    if k == "pab_custom_app":
        return f"URLs {_l(b.get('urls', []))}"
    if k in ("pab_security_rule", "pab_customization_rule"):
        return "controls: " + ", ".join((b.get("controls") or {}).keys())
    if k == "pab_access_rule":
        apps = []
        for seg, v in (b.get("applications") or {}).items():
            if v.get("accessMode") == "specific":
                apps += target_labels(v.get("specific") or {})
            else:
                apps.append(f"{seg}:{v.get('accessMode')}")
        ctl = list((b.get("dataControls") or {}).keys()) + list((b.get("loginControls") or {}).keys())
        return (f"access {(b.get('access') or {}).get('action', '?')} on {_l(apps)}"
                + (f" | controls: {', '.join(ctl)}" if ctl else ""))
    if k == "pab_signin_rule":
        return f"sign-in {b.get('action', '?')}"
    return b.get("description", "")


_UNAVAILABLE = re.compile(r"['\"]?([A-Za-z][A-Za-z0-9]+)['\"]? is not available for this tenant")


def unavailable_feature(detail: str) -> str | None:
    """Prisma Browser 403 for a control the tenant isn't licensed/enabled for -> the control's name."""
    m = _UNAVAILABLE.search(detail or "")
    return m.group(1) if m else None


def _drop_control(body: dict, name: str) -> bool:
    for key in ("controls", "dataControls"):
        c = body.get(key)
        if isinstance(c, dict) and name in c:
            del c[name]
            if not c:
                del body[key]
            return True
    return False


def failure_hint(detail: str, kind: str) -> str:
    d = detail.lower()
    if "not available for this tenant" in d:
        return ("that feature is not licensed or enabled on this tenant. Remove the control from the pack, "
                "or ask the account team to enable it.")
    if "must not be set when" in d or "not compatible with" in d:
        return "the API rejected a combination of settings in this rule - the pack needs adjusting (see the error)."
    if "http 401" in d:
        return "the token was rejected - check the client ID and secret."
    if "http 403" in d:
        return ("the service account lacks permission. Prisma Browser writes need the Superuser role; "
                "SCM needs a role that can edit configuration.") 
    if "http 404" in d and kind.startswith("pab_"):
        return ("the Prisma Browser API returned 'not found' - the Policy API (Beta) may not be enabled on this "
                "tenant, or there is no Prisma Browser license.")
    if "http 404" in d:
        return "the API path or folder was not found - check the folder name (e.g. 'Mobile Users')."
    if "http 409" in d or "already exists" in d or "not unique" in d:
        return "an item with this name exists elsewhere (another folder or snippet). Rename it or remove the other copy."
    if "http 400" in d or "invalid" in d or "e016" in d:
        return ("the tenant rejected a value - usually a referenced name that doesn't exist there "
                "(zone, App-ID, URL category, profile, EDL). Check the names in the error above.")
    if "http 5" in d:
        return "a server error on the Palo Alto side - wait a minute and run again (existing items are skipped)."
    if "does not exist" in d and "custom app" in d:
        return "the demo app this rule targets was not created - see the Demo app lines above."
    if "timed out" in d or "connection" in d:
        return "network problem reaching the Palo Alto API from this machine."
    return ""


# --------------------------------------------------------------------------- results
@dataclass
class Result:
    usecase: str
    kind: str
    name: str
    action: str  # created | exists | updated | deleted | absent | skipped | failed | would-create | would-update
    detail: str = ""
    obj_id: str = ""


class Runner:
    def __init__(self, scm: ScmClient | None, pab: PabClient | None, folder: str, position: str = "pre",
                 update: bool = False, continue_on_error: bool = True, edlp: EdlpClient | None = None, dlp=None):
        self.scm = scm
        self.pab = pab
        self.edlp = edlp
        self.dlp = dlp          # Enterprise DLP data profiles (Prisma Browser product)
        self.sections_deleted = 0
        self.folder = folder
        self.position = position
        self.update = update
        self.dry = False        # preview: compare with the tenant, write nothing (would-create / would-update)
        self.continue_on_error = continue_on_error
        self.results: list[Result] = []
        self.refs: dict[str, str] = {}  # custom app name -> id
        self.pending_notes: list[str] = []   # notes about the item being applied, printed after its result line
        self.dlp_alias: dict[str, str] = {}  # DLP profile name -> fallback profile name, when ours cannot be created
        self.total = 0

    def _log(self, r: Result, plan_item: "Planned | None" = None):
        self.results.append(r)
        icon = {"created": "+", "updated": "~", "exists": "=", "deleted": "-", "absent": " ",
                "skipped": ".", "failed": "!", "would-create": "+", "would-update": "~"}.get(r.action, " ")
        verb = {
            "created": "created",
            "updated": "updated",
            "exists": "unchanged",
            "deleted": "deleted",
            "absent": "not on the tenant - nothing to delete",
            "skipped": "skipped",
            "failed": "FAILED",
            "would-create": "new - will be created",
            "would-update": "changed - will be updated",
        }.get(r.action, r.action)
        n = len(self.results)
        prog = f"{n}/{self.total}" if self.total else str(n)
        print(f"  [{icon}] ({prog}) {KIND_LABEL.get(r.kind, r.kind)}: {r.name} - {verb}")
        if plan_item is not None and r.action in ("created", "updated"):
            d = describe(plan_item)
            if d:
                print(f"        {d}")
        if r.action == "failed":
            print(f"        error: {r.detail}")
            hint = failure_hint(r.detail, r.kind)
            if hint:
                print(f"        likely cause: {hint}")
        elif r.detail:
            print(f"        {r.detail}")
        for n in self.pending_notes:
            print(f"        note: {n}")
        self.pending_notes.clear()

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
                    found, err, tried = None, "", []
                    for f in dict.fromkeys([folder, "Shared", "Prisma Access", "All"]):
                        tried.append(f)
                        try:
                            found = self.scm.find(kind, name, f, self.position)
                        except ApiError as e:
                            err = str(e)
                            continue
                        if found:
                            break
                    if not found:
                        msg = (f"[{key}] referenced {kind} '{name}' not found via the API (looked in "
                               f"{', '.join(tried)}){' - ' + err if err else ''}. Predefined profiles are not "
                               f"always listed by the API, so check it exists in SCM; if it doesn't, the push "
                               f"will fail. {req.get('hint', '')}").strip()
                        warnings.append(msg)
        return warnings

    # ---- apply
    @staticmethod
    def creation_order(plan: list[Planned]) -> list[Planned]:
        """Prisma Browser inserts every new rule at the TOP of its rulebase, so each rulebase's rules are
        created last-to-first; the rulebase then ends up in pack order (specific rules first, catch-alls last)."""
        out, i = [], 0
        while i < len(plan):
            p = plan[i]
            if p.kind in PAB_KINDS:
                j = i
                while j < len(plan) and plan[j].kind == p.kind:
                    j += 1
                out += list(reversed(plan[i:j]))
                i = j
            else:
                out.append(p)
                i += 1
        return out

    def apply(self, plan: list[Planned]) -> dict[str, list[str]]:
        rule_ids: dict[str, list[str]] = {}
        self.total = len(plan)
        self.plan_names = {p.name for p in plan}
        for p in self.creation_order(plan):
            try:
                if p.kind == DLP_PROFILE_KIND:
                    self._apply_dlp_profile(p)
                elif p.is_edlp:
                    self._apply_edlp(p)
                elif p.is_pab:
                    self._apply_pab(p)
                else:
                    obj_id = self._apply_scm(p)
                    if p.is_rule and obj_id:
                        rule_ids.setdefault(p.kind, []).append(obj_id)
            except ApiError as e:
                self._log(Result(p.usecase, p.kind, p.name, "failed", str(e)
                                 + (" (optional item - the rest continues)" if p.optional else "")))
                if not self.continue_on_error and not p.optional:
                    raise
        return rule_ids

    def _apply_edlp(self, p: Planned) -> None:
        body = edlp_body(self.resolve_refs(p.body))
        existing = self.edlp.find(p.kind, p.name)
        if existing:
            oid = str(existing.get("id", ""))
            if self.update:
                self.edlp.update(p.kind, oid, body)
                self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=oid), p)
            else:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=oid), p)
            return
        created = self.edlp.create(p.kind, body)
        self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=str(created.get("id", "")),
                         detail="Endpoint DLP rulebase (not pushed to agents until 'Push Policies')"), p)

    def check_app_ids(self, p: Planned) -> Planned:
        """Security rules list predefined App-IDs. Drop any this tenant doesn't have (with a note) instead of failing
        the rule; app filters/groups the packs create are left alone."""
        apps = p.body.get("application")
        if p.kind != "security_rule" or not isinstance(apps, list):
            return p
        known = getattr(self, "plan_names", set())
        keep, gone = [], []
        for a in apps:
            if a == "any" or a in known:
                keep.append(a)
                continue
            key = "appid:" + a
            if key not in self.refs:
                try:
                    r = self.scm.request("GET", "/config/objects/v1/applications", params={"folder": self.folder, "name": a})
                    self.refs[key] = bool((r or {}).get("data")) if isinstance(r, dict) else True
                except ApiError as e:
                    self.refs[key] = e.status not in (400, 404)   # unknown errors: keep the App-ID, let the API decide
            (keep if self.refs[key] else gone).append(a)
        if not gone:
            return p
        if not keep:
            raise ApiError(0, f"none of the App-IDs exist on this tenant: {', '.join(gone)}")
        print(f"        note: App-ID(s) not on this tenant, left out of {p.name}: {', '.join(gone)}")
        return Planned(p.usecase, p.kind, p.name, {**p.body, "application": keep}, p.optional, p.order)

    def _apply_scm(self, p: Planned) -> str:
        p = self.check_app_ids(p)
        if self.dlp_alias:     # the POV DLP profile could not be created: point profile groups at the fallback
            import dataclasses
            p = dataclasses.replace(p, body=_swap_strings(p.body, self.dlp_alias))
        existing = self.scm.find(p.kind, p.name, self.folder, self.position)
        if existing:
            oid = existing.get("id", "")
            if self.update:
                self.scm.update(p.kind, oid, p.body, self.position)
                self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=oid), p)
            else:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=oid), p)
            return oid
        try:
            created = self.scm.create(p.kind, p.body, self.folder, self.position)
        except ApiError as e:
            if "already exists" not in str(e).lower():
                raise
            # lookup missed it (e.g. it sits in a parent/other folder) but the tenant has it: usable as is
            self._log(Result(p.usecase, p.kind, p.name, "exists",
                             detail="already on the tenant (found on create; not overwritten)"), p)
            return ""
        oid = created.get("id", "")
        self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=oid,
                         detail=f"in folder '{self.folder}'" + (f", {self.position}-rulebase" if p.is_rule else "")), p)
        return oid

    def resolve_refs(self, value: Any) -> Any:
        if isinstance(value, str) and value.startswith(REF_PREFIX):
            name = value[len(REF_PREFIX):]
            if name not in self.refs:
                found = self.pab.find_any_app(name)
                if not found:
                    raise ApiError(0, f"referenced application '{name}' does not exist")
                self.refs[name] = found["id"]
            return self.refs[name]
        if isinstance(value, str) and value.startswith(DG_REF):
            name = value[len(DG_REF):]
            key = "dg:" + name
            if not self.refs.get(key):
                found = self.pab.find_device_group(name)
                if not found:
                    raise ApiError(0, f"device group '{name}' does not exist")
                self.refs[key] = found.get("id") or found.get("deviceGroupId")
            return self.refs[key]
        if isinstance(value, str) and value.startswith(DLP_REF):
            name = value[len(DLP_REF):]
            key = "dlp:" + name
            if not self.refs.get(key):
                found = self.dlp.find_profile(name) if self.dlp else None
                if not found:
                    raise ApiError(0, f"DLP data profile '{name}' does not exist (Enterprise DLP license needed, "
                                      "or pick another profile in the DLP list)")
                self.refs[key] = str(found["id"])
            return self.refs[key]
        if isinstance(value, list):
            return [self.resolve_refs(v) for v in value]
        if isinstance(value, dict):
            out = {k: self.resolve_refs(v) for k, v in value.items() if k not in ("catalogApps", "sites")}
            if "catalogApps" in value or "sites" in value:
                out.update(self.expand_targets(value))
            return out
        return value

    def cie_email_domains(self) -> list[str]:
        """Email domains of the users synced to Prisma Browser from the Cloud Identity Engine (provider cie / sso)."""
        if "cie:domains" not in self.refs:
            doms = []
            for u in self.pab.list_users():
                mail = str(u.get("email") or "")
                if str(u.get("provider", "")).lower() in ("cie", "sso") and "@" in mail:
                    doms.append("@" + mail.split("@", 1)[1].lower())
            self.refs["cie:domains"] = sorted(set(doms))
        return self.refs["cie:domains"]

    def resolve_login_domains(self, body: dict) -> dict:
        """loginControls.*.domains may contain "cie": replaced by the CIE users' email domains at push time."""
        lc = body.get("loginControls")
        if not isinstance(lc, dict):
            return body
        for ctl in lc.values():
            if isinstance(ctl, dict) and isinstance(ctl.get("domains"), list) and "cie" in [str(d).lower() for d in ctl["domains"]]:
                found = self.cie_email_domains()
                if not found:
                    raise ApiError(0, "no users synced from Cloud Identity Engine to take login domains from - "
                                      "set pab_corp_email_domains to e.g. [\"@acme.com\"]")
                rest = [d for d in ctl["domains"] if str(d).lower() != "cie"]
                ctl["domains"] = list(dict.fromkeys(rest + found))
                self.pending_notes.append(f"allowed login domains from Cloud Identity Engine: {', '.join(found)}")
        return body

    def expand_targets(self, specific: dict) -> dict:
        """Pack shorthand inside applications.<segment>.specific:
        catalogApps: [catalog app names] -> applicationIds (predefined App-ID apps, so reporting shows the real app)
        sites: [host names]              -> urls patterns (test sites that are not real applications)"""
        out: dict = {}
        ids = list(self.resolve_refs(specific.get("applicationIds") or []))
        fallback_urls, used_url, missing = [], [], []
        for entry in _as_list(specific.get("catalogApps")):
            name, hosts = parse_app_entry(entry)
            key = "catalog:" + name.lower()
            if key not in self.refs:
                found = self.pab.find_catalog_app(name)
                self.refs[key] = found["id"] if found else None
                self.refs[key + ":urls"] = (found or {}).get("urls") or []
            if self.refs[key]:
                ids.append(self.refs[key])
                extra = [h for h in hosts if not host_covered(h, self.refs[key + ":urls"])]
                if extra:   # the catalog app exists but doesn't list this demo site -> match the site by URL too
                    fallback_urls += site_patterns(extra)
                    used_url.append(f"{name} (app) + {', '.join(extra)} (not in the app's URL list)")
            elif hosts:
                fallback_urls += site_patterns(hosts)
                used_url.append(f"{name} -> {', '.join(hosts)}")
            else:
                missing.append(name)
        if used_url:
            self.pending_notes.append(f"matched by URL: {'; '.join(used_url)}")
        if missing:
            self.pending_notes.append(f"not in this tenant's app catalog and no site given, skipped: {', '.join(missing)}")
        if ids:
            out["applicationIds"] = list(dict.fromkeys(ids))
        urls = list(specific.get("urls") or []) + site_patterns(_as_list(specific.get("sites"))) + fallback_urls
        if urls:   # rule input wants [{"url": "*://host/*"}] (reads come back as plain strings)
            out["urls"] = [{"url": u} for u in dict.fromkeys(u["url"] if isinstance(u, dict) else u for u in urls)]
        if specific.get("catalogApps") and not ids and not urls and not specific.get("webClassifications"):
            raise ApiError(0, f"none of the catalog apps were found: {', '.join(missing)}")
        return out

    def _apply_pab_app(self, p: Planned):
        typ = PAB_APP_KINDS[p.kind]
        existing = self.pab.find_app(p.name, typ)
        if existing:
            oid = existing.get("id", "")
            if self.dry:
                diff = self.update or not same_config({k: v for k, v in p.body.items() if k != "name"}, existing)
                self._log(Result(p.usecase, p.kind, p.name, "would-update" if diff else "exists", obj_id=oid), p)
            elif self.update or not same_config({k: v for k, v in p.body.items() if k != "name"}, existing):
                self.pab.update_app(oid, p.body, typ)
                self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=oid), p)
            else:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=oid), p)
        elif self.dry:
            oid = "(new)"
            self._log(Result(p.usecase, p.kind, p.name, "would-create"), p)
        else:
            oid = self.pab.create_app(p.body, typ).get("id", "")
            self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=oid,
                             detail=f"Prisma Browser > Applications ({typ}), id {oid}"), p)
        self.refs[p.name] = oid

    def _apply_device_group(self, p: Planned):
        """Device group (posture attributes) that rules scope to with device_groups. An existing group whose
        attributes differ from the pack is updated, so the posture check always matches the Variables."""
        existing = self.pab.find_device_group(p.name)
        if existing:
            oid = existing.get("id") or existing.get("deviceGroupId", "")
            if self.dry:
                diff = self.update or _differs(p.body.get("attributes") or {}, existing.get("attributes") or {})
                self._log(Result(p.usecase, p.kind, p.name, "would-update" if diff else "exists", obj_id=oid,
                                 detail=f"posture: {posture_text(p.body)}" if diff else ""), p)
            elif self.update or _differs(p.body.get("attributes") or {}, existing.get("attributes") or {}):
                self.pab.update_device_group(oid, p.body)
                self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=oid,
                                 detail=f"posture: {posture_text(p.body)}"), p)
            else:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=oid), p)
        elif self.dry:
            oid = "(new)"
            self._log(Result(p.usecase, p.kind, p.name, "would-create", detail=f"posture: {posture_text(p.body)}"), p)
        else:
            made = self.pab.create_device_group(p.body)
            oid = made.get("id") or made.get("deviceGroupId", "")
            self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=oid,
                             detail=f"Prisma Browser > Device Groups, id {oid}; posture: {posture_text(p.body)}"), p)
        self.refs["dg:" + p.name] = oid

    def _apply_dlp_profile(self, p: Planned):
        """Enterprise DLP data profile the Prisma Browser DLP rules use (rules reference it as @dlp:<name>)."""
        if not self.dlp:
            self._log(Result(p.usecase, p.kind, p.name, "skipped", "Enterprise DLP client disabled"))
            return
        existing = self.dlp.find_profile(p.name)
        if self.dry:
            oid = str(existing.get("id", "")) if existing else "(new)"
            self._log(Result(p.usecase, p.kind, p.name, "exists" if existing else "would-create", obj_id=oid), p)
            self.refs["dlp:" + p.name] = oid
            return
        if existing:
            oid = str(existing.get("id", ""))
            if self.update:
                self.dlp.update_profile(oid, p.body)
                self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=oid), p)
            else:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=oid,
                                 detail=self._dlp_filtering(p, oid).lstrip("; ")), p)
        else:
            try:
                created = self.dlp.create_profile(p.body)
            except ApiError as e:
                # the DLP API would not create it: use the predefined Sensitive Content profile instead, so the
                # rules that need a DLP profile are still created
                fb = self.dlp.find_profile(DLP_FALLBACK)
                if not fb:
                    raise
                oid = str(fb["id"])
                self.refs["dlp:" + p.name] = oid
                self.dlp_alias[p.name] = DLP_FALLBACK
                self._log(Result(p.usecase, p.kind, p.name, "skipped",
                                 f"could not be created ({str(e)[:160]}); the DLP rules use the predefined "
                                 f"'{DLP_FALLBACK}' profile instead (id {oid})"), p)
                return
            oid = str(created.get("id") or (self.dlp.find_profile(p.name) or {}).get("id") or "")
            extra = self._dlp_filtering(p, oid)
            self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=oid,
                             detail=f"Enterprise DLP > Data Profiles, id {oid}{extra}"), p)
        self.refs["dlp:" + p.name] = oid
        if self.scm:
            self.wait_for_scm_data_profile(p.name)

    def _dlp_filtering(self, p: Planned, oid: str) -> str:
        """Block + non-file inspection on the POV profile's data filtering profile (pack key 'inline')."""
        inline = (p.body or {}).get(self.dlp.FILTERING_KEY) or {}
        if not inline:
            return ""
        action, non_file = inline.get("action", "block"), bool(inline.get("non_file_based", True))
        try:
            if self.dlp.set_filtering(oid, p.name, action, non_file):
                return f"; data filtering profile: action {action}, non-file {'on' if non_file else 'off'}"
            return "; data filtering profile not found yet - set its action in SCM"
        except ApiError as e:
            return f"; could not set the data filtering profile action ({str(e)[:120]})"

    def wait_for_scm_data_profile(self, name: str, timeout: int | None = None) -> bool:
        """Enterprise DLP profiles reach SCM as data filtering profiles a little later; Prisma Access profile groups
        can only reference the profile once SCM lists it."""
        import os
        import time
        timeout = int(os.environ.get("POV_DLP_SYNC_WAIT", "180")) if timeout is None else timeout
        deadline = time.time() + timeout
        while True:
            for f in dict.fromkeys([self.folder, "Shared", "Prisma Access", "All"]):
                try:
                    if self.scm.find("data_filtering_profile", name, f, self.position):
                        return True
                except ApiError:
                    pass
            if time.time() >= deadline:
                self.pending_notes.append(f"data profile '{name}' is not visible in SCM yet - if the DLP profile groups "
                                          "fail, push again in a few minutes")
                return False
            print(f"        waiting for SCM to list data profile '{name}'...")
            time.sleep(15)

    def _apply_pab(self, p: Planned):
        if not self.pab:
            self._log(Result(p.usecase, p.kind, p.name, "skipped", "Prisma Browser client disabled"))
            return
        if p.kind in PAB_APP_KINDS:
            return self._apply_pab_app(p)
        if p.kind == DLP_PROFILE_KIND:
            return self._apply_dlp_profile(p)
        if p.kind == PAB_DEVICE_GROUP_KIND:
            return self._apply_device_group(p)
        orig = p  # keep app names (not IDs) for the run log
        p = Planned(p.usecase, p.kind, p.name, self.resolve_login_domains(self.resolve_refs(p.body)), p.optional, p.order)
        existing = self.pab.find(p.kind, p.name)
        changed_keys: list[str] = []
        have: dict = {}
        if existing and not self.update:
            # delta push: an existing rule is only touched when the pack (with the current Variables) sets something
            # the tenant holds differently; identical rules are left alone
            have = (self.pab.get(p.kind, existing["id"]) if existing.get("id") else {}) or existing
            want = {k: v for k, v in p.body.items() if k != "name"}
            changed_keys = [k for k, v in want.items() if k in have and not same_config(v, have[k])]
            if changed_keys:
                # the last push may have adjusted the rule for this tenant (exact hosts only): same rule, not a change
                trimmed = copy.deepcopy(want)
                if _drop_wildcard_urls(trimmed) and same_config(trimmed, have):
                    changed_keys = []
            if not changed_keys:
                self._log(Result(p.usecase, p.kind, p.name, "exists", obj_id=existing.get("id", "")), orig)
                return
        if self.dry:
            if existing:
                self._log(Result(p.usecase, p.kind, p.name, "would-update", obj_id=existing.get("id", ""),
                                 detail="changed: " + "; ".join(change_notes(p.body, have, changed_keys)
                                                                 if changed_keys else ["rewrite all"])), orig)
            else:
                self._log(Result(p.usecase, p.kind, p.name, "would-create"), orig)
            return
        replaced = False
        if existing and p.kind == "pab_access_rule" and "dlp" not in p.body:
            full = self.pab.get(p.kind, existing["id"]) if existing.get("id") else {}
            if (full.get("dlp") or {}).get("profile") or (full.get("dataControls") or {}).get("dlpProfile"):
                # the pack no longer attaches a DLP profile: PATCH can't remove it reliably (omitted fields are kept,
                # and the new controls are validated against the old profile), so the rule is recreated
                self.pab.delete(p.kind, existing["id"])
                existing, replaced = None, True
        body, dropped = copy.deepcopy(p.body), []
        if existing:
            body.pop("name", None)
        for _ in range(12):
            try:
                if existing:
                    created = self.pab.update(p.kind, existing["id"], body) or {"id": existing["id"]}
                else:
                    created = self.pab.create(p.kind, body)
                break
            except ApiError as e:
                if "evidencetype" in str(e).lower() and (body.get("tracking") or {}).get("evidenceType"):
                    ev = body["tracking"].pop("evidenceType")
                    dropped.append(f"evidence type '{ev}' (kept enhanced logging; tenant said: {str(e)[:160]})")
                    continue
                if ("not compatible" in str(e).lower() or "genaiprompt" in str(e).lower()) \
                        and "genAIPrompt" in (body.get("dataControls") or {}):
                    body["dataControls"].pop("genAIPrompt")
                    dropped.append(f"genAIPrompt control (prompt collection flag kept; tenant said: {str(e)[:120]})")
                    continue
                if "wildcard not supported" in str(e).lower() and _drop_wildcard_urls(body):
                    # some controls (custom header / user agent) take exact hosts only: keep *://host/*, drop *://*.host/*
                    dropped.append("wildcard subdomain URLs (this control accepts exact hosts only)")
                    continue
                feat = unavailable_feature(str(e))
                if not feat or not _drop_control(body, feat):
                    raise
                dropped.append(feat)
                had = orig.body.get("controls") or orig.body.get("dataControls")
                left = body.get("controls") or body.get("dataControls")
                if had and not left and body.get("access", {}).get("action", "allow") == "allow":
                    self._log(Result(p.usecase, p.kind, p.name, "skipped",
                                     f"none of its controls are available on this tenant ({', '.join(dropped)})"), orig)
                    return
        else:
            raise ApiError(0, "too many unavailable controls")
        if existing:
            parts = ([f"changed: {'; '.join(change_notes(p.body, have, changed_keys))}"] if changed_keys else []) + \
                    ([f"adjusted for this tenant: {', '.join(dropped)}"] if dropped else [])
            self._log(Result(p.usecase, p.kind, p.name, "updated", obj_id=existing.get("id", ""),
                             detail="; ".join(parts)), orig)
            return
        note = f"; adjusted for this tenant: {', '.join(dropped)}" if dropped else ""
        if replaced:
            note = "; recreated to remove the DLP profile the pack no longer sets" + note
        self._log(Result(p.usecase, p.kind, p.name, "created", obj_id=created.get("id", ""),
                         detail=f"Prisma Browser > {RULEBASE_LABEL.get(p.kind, p.kind)} rulebase (draft), "
                                f"mode {p.body.get('mode', '?')}{note}"), orig)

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

    def move_rules_to_top(self, rule_ids: dict[str, list[str]], names: dict[str, str] | None = None):
        """Move rules to the top of the pre-rulebase, preserving the order they appear in the packs."""
        names = names or {}
        for kind, ids in rule_ids.items():
            failed = 0
            for oid in reversed(ids):
                try:
                    self.scm.move_rule(kind, oid, "top", self.position)
                except ApiError as e:
                    failed += 1
                    print(f"  [!] could not move {names.get(oid, oid)}: {e}")
            print(f"  {KIND_LABEL.get(kind, kind)}s now at the top of the {self.position}-rulebase in "
                  f"'{self.folder}', in this order:")
            for i, oid in enumerate(ids, 1):
                print(f"     {i:>2}. {names.get(oid, oid)}")
            if failed:
                print(f"  {failed} rule(s) could not be moved - check their position in SCM.")

    # ---- cleanup
    def _delete_named(self, p: Planned, name: str):
        """Delete one item by name; returns the deleted object or None."""
        if p.kind == DLP_PROFILE_KIND:
            existing = self.dlp.find_profile(name) if self.dlp else None
            if existing:
                self.dlp.delete_profile(str(existing["id"]))
        elif p.is_edlp:
            existing = self.edlp.find(p.kind, name) if self.edlp else None
            if existing:
                self.edlp.delete(p.kind, str(existing["id"]))
        elif p.is_pab:
            if not self.pab:
                return None
            if p.kind in PAB_APP_KINDS:
                existing = self.pab.find_app(name, PAB_APP_KINDS[p.kind])
                if existing:
                    self.pab.delete_app(existing["id"], PAB_APP_KINDS[p.kind])
            elif p.kind == PAB_DEVICE_GROUP_KIND:
                existing = self.pab.find_device_group(name)
                if existing:
                    self.pab.delete_device_group(existing.get("id") or existing.get("deviceGroupId"))
            else:
                existing = self.pab.find(p.kind, name)
                if existing:
                    self.pab.delete(p.kind, existing["id"])
        else:
            existing = self.scm.find(p.kind, name, self.folder, self.position)
            if existing:
                self.scm.delete(p.kind, existing["id"])
        return existing

    def cleanup(self, plan: list[Planned], prefix: str | None = None):
        """Delete what the packs define. With `prefix`, items still named the old way (<prefix>-<name>, before
        names moved to <name>-<prefix>) are deleted too."""
        rank = {k: i for i, k in enumerate(CLEANUP_ORDER)}
        self.total = len(plan)
        for p in sorted(plan, key=lambda x: rank.get(x.kind, 99)):
            names = [p.name]
            if prefix and p.name.endswith(f"-{prefix}"):
                names.append(f"{prefix}-{p.name[:-len(prefix) - 1]}")
            for name in names:
                try:
                    existing = self._delete_named(p, name)
                    if existing or name == p.name:
                        self._log(Result(p.usecase, p.kind, name, "deleted" if existing else "absent"))
                except ApiError as e:
                    self._log(Result(p.usecase, p.kind, name, "failed", str(e)))

    def cleanup_legacy_apps(self, prefix: str):
        """Custom apps earlier toolkit versions created (PAB-...-<prefix> / <prefix>-PAB-...). Rules now target
        predefined catalog apps or URLs, so the packs no longer list these; delete them by name pattern."""
        if not (self.pab and prefix):
            return
        pat = re.compile(rf"^(PAB-.+-{re.escape(prefix)}|{re.escape(prefix)}-PAB-.+)$")
        try:
            apps = [a for a in self.pab.list_custom_apps() if pat.match(a.get("name") or "")]
        except ApiError as e:
            print(f"  could not list custom apps: {e}")
            return
        self.total += len(apps)
        for a in apps:
            try:
                self.pab.delete_app(a["id"])
                self._log(Result("apps", PAB_APP_KIND, a["name"], "deleted", detail="old POV custom app (now a predefined app or URL)"))
            except ApiError as e:
                self._log(Result("apps", PAB_APP_KIND, a["name"], "failed", str(e)))

    def arrange_sections(self, plan: list[Planned]) -> None:
        """Group the POV rules into rulebase sections by control type (pack field `section`): create missing sections,
        put each rule at the bottom of its section in plan order, then move the POV sections to the top in plan order.
        The tenant's own rules and sections keep their order below them."""
        if not self.pab:
            return
        by_kind: dict[str, list[Planned]] = {}
        for p in plan:
            if p.kind in PAB_KINDS and p.kind != PAB_APP_KIND and p.section:
                by_kind.setdefault(p.kind, []).append(p)
        for kind, items in by_kind.items():
            try:
                existing = self.pab.policy_items(kind)
                rules = {i["name"]: i["id"] for i in existing if str(i.get("type", "rule")).lower() != "section"}
                sections = {i["name"]: i["id"] for i in existing if str(i.get("type", "")).lower() == "section"}
                order: list[str] = []
                for p in items:
                    if p.section not in order:
                        order.append(p.section)
                made = []
                for name in order:
                    if name not in sections:
                        sid = self.pab.create_section(kind, name)
                        if not sid:   # create returned no id: look it up before moving anything
                            sid = next((i["id"] for i in self.pab.policy_items(kind)
                                        if str(i.get("type", "")).lower() == "section" and i.get("name") == name), None)
                        if not sid:
                            raise ApiError(0, f"section '{name}' was not created")
                        sections[name] = sid
                        made.append(name)
                moves = [{"subject": {"type": "Rule", "id": rules[p.name]},
                          "target": {"position": "bottom", "sectionId": sections[p.section]}}
                         for p in items if p.name in rules]
                moves += [{"subject": {"type": "Section", "id": sections[name]},
                           "target": {"position": "top", "sectionId": None}} for name in reversed(order)]
                for i in range(0, len(moves), 100):
                    self.pab.move(kind, moves[i:i + 100])
                placed = sum(1 for p in items if p.name in rules)
                print(f"  {RULEBASE_LABEL.get(kind, kind)}: {placed} rule(s) grouped into {len(order)} section(s)"
                      + (f" (new: {', '.join(made)})" if made else ""))
            except ApiError as e:
                print(f"  {RULEBASE_LABEL.get(kind, kind)}: could not group rules into sections - {e}")

    def cleanup_sections(self, plan: list[Planned]) -> None:
        """Delete the POV sections named in the packs once their rules are gone (only empty sections)."""
        if not self.pab:
            return
        for kind in {p.kind for p in plan if p.section and p.kind in PAB_KINDS}:
            names = {p.section for p in plan if p.kind == kind and p.section}
            try:
                items = self.pab.policy_items(kind)
            except ApiError:
                continue
            used = {i.get("sectionId") for i in items if str(i.get("type", "rule")).lower() != "section"}
            for i in items:
                if str(i.get("type", "")).lower() == "section" and i.get("name") in names:
                    if i["id"] in used:
                        print(f"  section '{i['name']}' kept - it still holds rules")
                        continue
                    try:
                        self.pab.delete_section(kind, i["id"])
                        self.sections_deleted += 1
                        print(f"  section '{i['name']}' deleted")
                    except ApiError as e:
                        print(f"  section '{i['name']}' not deleted - {e}")

    def summary_table(self) -> str:
        acts = ["created", "updated", "exists", "deleted", "absent", "failed", "skipped"]
        by: dict[str, dict[str, int]] = {}
        for r in self.results:
            by.setdefault(r.kind, {}).setdefault(r.action, 0)
            by[r.kind][r.action] += 1
        used = [a for a in acts if any(a in v for v in by.values())]
        if not by:
            return "  (nothing was processed)"
        w = max(len(KIND_LABEL.get(k, k)) for k in by) + 2
        lines = ["  " + "".ljust(w) + "".join(a.rjust(9) for a in used)]
        for k, v in by.items():
            lines.append("  " + KIND_LABEL.get(k, k).ljust(w) + "".join(str(v.get(a, "")).rjust(9) for a in used))
        tot = {a: sum(v.get(a, 0) for v in by.values()) for a in used}
        lines.append("  " + "Total".ljust(w) + "".join(str(tot[a]).rjust(9) for a in used))
        return "\n".join(lines)

    def summary(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in self.results:
            out[r.action] = out.get(r.action, 0) + 1
        return out


# --------------------------------------------------------------------------- run report
def _cell(text) -> str:
    return str(text or "").replace("|", "/").replace("\n", "<br>")   # `cmd` stays as Markdown code


SAME_AS_BROWSER = "Same as Prisma Browser"


def ext_expect(step: dict) -> str:
    """Extension column text: "same" in a pack -> "Same as Prisma Browser"; otherwise the different behaviour."""
    v = str(step.get("expect_ext") or "").strip()
    return SAME_AS_BROWSER if not v or v.lower() == "same" else v


def demo_sections(order: list[str], cases: dict[str, UseCase], variables: dict) -> list[str]:
    """Policy-group names in the order their rules appear in the packs (prefix suffix removed)."""
    seen: list[str] = []
    for key in order:
        for o in cases[key].objects or []:
            sec = section_label(o.get("section"), variables)
            if sec and sec not in seen:
                seen.append(sec)
    return seen


def section_label(sec, variables: dict) -> str:
    """'Generative AI - ${prefix}' -> 'Generative AI'."""
    if not sec:
        return ""
    txt = render(str(sec), variables)
    suffix = " - " + str(variables.get("prefix", ""))
    return txt[: -len(suffix)] if variables.get("prefix") and txt.endswith(suffix) else txt.split(" - ${")[0]


def demo_script_lines(order: list[str], cases: dict[str, UseCase], variables: dict) -> list[str]:
    """Demo script as tables. Steps with a section (Prisma Browser) go in one table grouped by policy group,
    with what to expect in Prisma Browser and in the Prisma Browser Extension; other packs get a table each."""
    lines: list[str] = []
    prereq = [(cases[k].title, cases[k].prerequisites) for k in order if cases[k].prerequisites and cases[k].demo]
    if prereq:
        lines += ["### Before the demo", ""]
        for title, items in prereq:
            lines += [f"- **{title}**"] + [f"  - {render(x, variables)}" for x in items]
        lines.append("")
    grouped: dict[str, list[dict]] = {}
    for key in order:
        for st in cases[key].demo or []:
            if st.get("section"):
                grouped.setdefault(section_label(st["section"], variables), []).append(st)
    if grouped:
        secs = [x for x in demo_sections(order, cases, variables) if x in grouped] + \
               [x for x in grouped if x not in demo_sections(order, cases, variables)]
        lines += ["### Prisma Browser tests", "",
                  "| What | How | Behavior (Prisma Browser) | Behavior (Prisma Extension) |", "|---|---|---|---|"]
        for sec in secs:
            lines.append(f"| **{_cell(sec)}** | | | |")
            for st in grouped[sec]:
                ext = ext_expect(st)
                ext = ext if ext == SAME_AS_BROWSER else f"**{ext}**"   # different behaviour stands out
                lines.append("| " + " | ".join([_cell(render(st.get(k, ""), variables)) for k in ("show", "how", "expect")]
                                                + [_cell(render(ext, variables))]) + " |")
        lines.append("")
    for key in order:
        steps = [st for st in cases[key].demo or [] if not st.get("section")]
        if not steps:
            continue
        lines += [f"### {cases[key].title}", "", "| What | How | Behavior | Where to look |", "|---|---|---|---|"]
        for st in steps:
            lines.append("| " + " | ".join(_cell(render(st.get(k, ""), variables))
                                            for k in ("show", "how", "expect", "where")) + " |")
        lines.append("")
    return lines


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
    lines += ["", "## Demo script", ""] + demo_script_lines(order, cases, variables)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))
    path.with_suffix(".json").write_text(json.dumps([r.__dict__ for r in results], indent=2))
    return path
