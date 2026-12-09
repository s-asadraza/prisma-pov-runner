"""Command-line interface shared by the two product tools.

    python prisma_access.py  list | show | plan | test | apply | push | cleanup | export
    python prisma_browser.py list | show | plan | test | apply | publish | cleanup | export
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import __version__
from .auth import AuthError, TokenProvider
from .clients import (ALL_PAB_KINDS, DLP_BASE, DLP_PROFILE_KIND, EDLP_KINDS, EdlpClient, PAB_APP_KINDS, PAB_BASE, SCM_BASE, SCM_KINDS, ApiError, DlpClient, PabClient,
                      ScmClient)
from .engine import (Runner, build_plan, load_usecases, merged_variables, resolve_order,
                     select_items, write_report)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = Path(os.environ.get("POV_CONFIG") or ROOT / "tenants.yaml")


@dataclass(frozen=True)
class Product:
    key: str
    name: str
    prog: str
    packs_dir: Path
    kinds: frozenset
    backend: str = "scm"          # scm (Strata Cloud Manager config) | pab (Prisma Browser) | edlp (Endpoint DLP)
    blurb: str = ""


PRODUCTS = {
    "access": Product("access", "Prisma Access", "prisma_access.py", ROOT / "packs" / "prisma-access",
                      frozenset(SCM_KINDS) | {"dlp_data_profile"}),
    "browser": Product("browser", "Prisma Browser", "prisma_browser.py", ROOT / "packs" / "prisma-browser",
                       frozenset(ALL_PAB_KINDS), "pab"),
    "adem": Product("adem", "ADEM", "prisma_adem.py", ROOT / "packs" / "adem", frozenset(SCM_KINDS), "scm"),
    "edlp": Product("edlp", "Endpoint DLP", "endpoint_dlp.py", ROOT / "packs" / "endpoint-dlp",
                    frozenset(EDLP_KINDS) | {"dlp_data_profile"}, "edlp"),
}


# --------------------------------------------------------------------------- Prisma Access folders
# UI name -> API name. Real tenants report the top folder as "Prisma Access" (older docs call it "Shared";
# the API accepts "Shared" on create but returns nothing for it on lookup, which breaks idempotency).
FOLDER_API = {"prisma access": "Prisma Access", "shared": "Prisma Access",
              "mobile users container": "Mobile Users Container",
              "remote networks": "Remote Networks", "mobile users": "Mobile Users",
              "mobile users explicit proxy": "Mobile Users Explicit Proxy", "service connections": "Service Connections"}
FOLDER_LABEL: dict[str, str] = {"Shared": "Prisma Access"}
# folders POV policy may be written to, and the deployments a push of that folder must target
SELECTABLE_FOLDERS = {"Prisma Access": ["Mobile Users", "Remote Networks"],
                      "Mobile Users Container": ["Mobile Users"],
                      "Remote Networks": ["Remote Networks"]}
DEFAULT_FOLDER = "Prisma Access"


def resolve_folder(scm, folder: str) -> str:
    """Use the folder name the tenant itself reports (Prisma Access vs the legacy Shared)."""
    try:
        names = {f.get("name") for f in scm.list_folders()}
    except Exception:
        return folder
    if folder not in names:
        for alt in ("Prisma Access", "Shared"):
            if folder in ("Prisma Access", "Shared") and alt in names:
                print(f"  folder '{folder}' not on this tenant - using '{alt}'")
                return alt
    return folder


def api_folder(name: str) -> str:
    return FOLDER_API.get((name or "").strip().lower(), (name or "").strip())


def folder_label(api_name: str) -> str:
    return FOLDER_LABEL.get(api_name, api_name)


def push_targets(folder: str) -> list[str]:
    f = api_folder(folder)
    return SELECTABLE_FOLDERS.get(f, [f])


# --------------------------------------------------------------------------- config helpers
_SA_RE = re.compile(r"@(\d+)\.iam\.panserviceaccount\.com\s*$", re.I)


def tsg_from_client_id(client_id: str) -> str:
    """Service-account client IDs embed the TSG: <name>@<tsg>.iam.panserviceaccount.com."""
    m = _SA_RE.search(client_id or "")
    return m.group(1) if m else ""


def load_tenant(args) -> dict:
    cfg: dict = {}
    if getattr(args, "tenant", None):
        path = Path(args.config)
        if not path.exists():
            raise SystemExit(f"Config file {path} not found (copy tenants.example.yaml to tenants.yaml)")
        tenants = (yaml.safe_load(path.read_text()) or {}).get("tenants", {})
        if args.tenant not in tenants:
            raise SystemExit(f"Tenant '{args.tenant}' not in {path}. Known: {', '.join(tenants) or 'none'}")
        cfg = dict(tenants[args.tenant])
        cfg["_name"] = args.tenant
    else:
        cfg["_name"] = os.environ.get("SCM_TENANT_NAME", "env-tenant")
    cfg["client_id"] = (os.environ.get("SCM_CLIENT_ID") or cfg.get("client_id") or "").strip()
    explicit = str(os.environ.get("SCM_TSG_ID") or cfg.get("tsg_id") or "").strip()
    derived = tsg_from_client_id(cfg["client_id"])
    if explicit and derived and explicit != derived:
        print(f"WARNING: tsg_id {explicit} differs from the TSG in the client ID ({derived}); using {explicit}")
    cfg["tsg_id"] = explicit or derived
    secret = os.environ.get("SCM_CLIENT_SECRET") or ""
    if not secret and cfg.get("client_secret_env"):
        secret = os.environ.get(cfg["client_secret_env"], "")
    cfg["client_secret"] = secret or cfg.get("client_secret", "")
    return cfg


def tenant_variables(cfg: dict, product: Product) -> dict:
    """Tenant variables: shared 'variables' plus product-specific 'access_variables'/'browser_variables'."""
    return (cfg.get("variables") or {}) | (cfg.get(f"{product.key}_variables") or {})


def parse_vars(pairs: list[str]) -> dict:
    out = {}
    for p in pairs or []:
        if "=" not in p:
            raise SystemExit(f"--var expects key=value, got '{p}'")
        k, v = p.split("=", 1)
        out[k.strip()] = yaml.safe_load(v) if v.strip() else ""
    return out


def split_list(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values or []:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def make_clients(cfg: dict, args, need_scm: bool, need_pab: bool):
    missing = [k for k in ("client_id", "client_secret") if not cfg.get(k)]
    if missing:
        raise SystemExit("Missing credentials: " + ", ".join(missing) +
                         " (set in tenants.yaml or SCM_CLIENT_ID / SCM_CLIENT_SECRET)")
    if not cfg.get("tsg_id"):
        raise SystemExit(f"No TSG ID: the client ID '{cfg['client_id']}' is not in the usual "
                         "<name>@<tsg>.iam.panserviceaccount.com form, so set tsg_id (or SCM_TSG_ID) as well.")
    tokens = TokenProvider(cfg["client_id"], cfg["client_secret"], cfg["tsg_id"])
    scm = ScmClient(tokens, base=cfg.get("scm_base", SCM_BASE), verbose=args.verbose) if need_scm else None
    pab = PabClient(tokens, base=cfg.get("pab_base", PAB_BASE), verbose=args.verbose) if need_pab else None
    return tokens, scm, pab


def dlp_client(cfg: dict, verbose: bool = False) -> DlpClient:
    tokens, _, _ = make_clients(cfg, argparse.Namespace(verbose=verbose), need_scm=False, need_pab=False)
    return DlpClient(tokens, base=cfg.get("dlp_base", DLP_BASE), verbose=verbose)


def cmd_dlp_profiles(args, product):
    cfg = load_tenant(args)
    try:
        profiles = dlp_client(cfg, args.verbose).list_data_profiles()
    except ApiError as e:
        raise SystemExit(f"FAIL Enterprise DLP API ({e.status}): {e}. The service account needs access to "
                         "Enterprise DLP on this tenant.")
    if not profiles:
        print("No DLP data profiles returned.")
        return
    print(f"{len(profiles)} DLP data profile(s):\n")
    print(f"  {'ID':<14} NAME")
    for p in profiles:
        print(f"  {str(p.get('id')):<14} {p.get('name', '')}")
    print("\nPrisma Browser: --var 'pab_dlp={profileId: \"<ID>\"}'   "
          "Prisma Access: --var 'dlp_data_profiles=[\"<NAME>\"]'")


def cmd_inspect(args, product):
    """Raw JSON of what the tenant already has, so the pack format can be matched to the real API."""
    cfg = load_tenant(args)
    tokens, _, _ = make_clients(cfg, args, need_scm=False, need_pab=False)
    cli = EdlpClient(tokens, verbose=args.verbose)
    for title, path in (("Endpoint DLP rules", "/v2/api/endpoint-policies"), ("Peripherals", "/v2/api/peripherals")):
        print(f"===== {title}  GET {path}")
        try:
            print(json.dumps(cli.raw(path), indent=2)[:20000])
        except ApiError as e:
            print(f"  HTTP {e.status}: {e}")
        print()
    print("Tip: create one rule of each type by hand in SCM first, then run this again - the JSON shows the exact\n"
          "format the toolkit must send (engine.edlp_body).")


def confirm(msg: str, assume_yes: bool) -> None:
    if assume_yes:
        return
    if not sys.stdin.isatty():
        raise SystemExit("Refusing to run non-interactively without --yes")
    if input(f"{msg} [y/N]: ").strip().lower() not in ("y", "yes"):
        raise SystemExit("Aborted.")


def context(args, product: Product):
    cases = load_usecases(product.packs_dir)
    cfg = load_tenant(args)
    default_key = f"{product.key}_usecases"
    selected = split_list(args.usecase) or cfg.get(default_key) or []
    if not selected:
        raise SystemExit("Choose at least one --usecase (or 'all'). Run 'list' to see options.")
    order = resolve_order(selected, cases, with_deps=not getattr(args, "no_deps", False))
    overrides = tenant_variables(cfg, product) | parse_vars(args.var)
    if product.backend == "pab" and getattr(args, "mode", None):
        overrides["pab_mode"] = args.mode
    variables = merged_variables(order, cases, overrides, tsg_id=cfg.get("tsg_id"))
    folder = api_folder(getattr(args, "folder", None) or cfg.get("folder") or DEFAULT_FOLDER)
    # cleanup ignores 'when' so it also removes items created earlier with different variables
    plan = build_plan(order, cases, variables, allowed_kinds=set(product.kinds),
                      ignore_when=getattr(args, "cmd", "") == "cleanup")
    args.full_plan = plan
    only = split_list(getattr(args, "only", None))
    if getattr(args, "cmd", "") == "cleanup" and product.backend == "pab":
        # Prisma Browser keeps the DLP data profile: it is reusable (Prisma Access, Endpoint DLP, the next POV)
        kept = [p.name for p in plan if p.kind == DLP_PROFILE_KIND]
        plan = [p for p in plan if p.kind != DLP_PROFILE_KIND]
        if kept:
            print(f"Keeping the DLP data profile {', '.join(kept)} (reusable)")
    if only:
        if getattr(args, "cmd", "") == "cleanup":
            # delete the picked rules plus the objects only they use; objects a rule that stays still needs are kept
            full = plan
            picked, deps, unmatched = select_items(full, only, with_deps=True)
            rule_kinds = {p.kind for p in full if p.kind.endswith("_rule") or p.kind.endswith("_policy")}
            picked_names = {p.name for p in picked}
            staying = [p.name for p in full if p.kind in rule_kinds and p.name not in picked_names]
            still_used = select_items(full, staying, with_deps=True)[1] if staying else set()
            auto = deps - still_used
            plan = [p for p in full if (p.name in picked_names and p.name not in deps) or p.name in auto]
        else:
            plan, auto, unmatched = select_items(plan, only, with_deps=True)
        for u in unmatched:
            print(f"WARNING: --only '{u}' matched nothing in packs {', '.join(order)}")
        if not plan:
            raise SystemExit("--only matched nothing. Use 'plan' to see item names.")
        picked = len(plan) - len(auto)
        print(f"Selected {picked} item(s)" + (f" + {len(auto)} required by them: {', '.join(sorted(auto))}"
                                               if auto else ""))
    return cases, cfg, order, variables, folder, plan


# --------------------------------------------------------------------------- commands
def cmd_list(args, product):
    cases = load_usecases(product.packs_dir)
    print(f"{product.name} packs\n")
    print(f"{'PACK':<26} {'ITEMS':>5}  TITLE")
    for k, uc in cases.items():
        deps = f"  (needs: {', '.join(uc.depends_on)})" if uc.depends_on else ""
        print(f"{k:<26} {len(uc.objects):>5}  {uc.title}{deps}")


def cmd_show(args, product):
    cases = load_usecases(product.packs_dir)
    for k in split_list([args.usecase_name]):
        uc = cases.get(k) or sys.exit(f"Unknown pack {k}")
        print(f"\n== {uc.title} ({k})\n{uc.description}\n")
        if uc.prerequisites:
            print("Prerequisites:")
            for p in uc.prerequisites:
                print(f"  - {p}")
        print("\nVariables (override with --var key=value or tenants.yaml):")
        for vk, vv in uc.variables.items():
            print(f"  {vk} = {json.dumps(vv)}")
        print("\nItems:")
        for o in uc.objects:
            cond = f"   [when {o['when']}]" if o.get("when") else ""
            print(f"  - {o['kind']:<24} {o['body'].get('name')}{cond}")
        if uc.demo:
            print("\nDemo steps:")
            for i, s in enumerate(uc.demo, 1):
                print(f"  {i}. {s.get('show')}")


def cmd_plan(args, product):
    cases, cfg, order, variables, folder, plan = context(args, product)
    if args.output == "json":
        print(json.dumps([{"usecase": p.usecase, "kind": p.kind, "body": p.body} for p in plan], indent=2))
        return
    where = {"scm": f"folder '{folder}'", "pab": "Prisma Browser draft", "edlp": "Endpoint DLP rulebase"}[product.backend]
    print(f"Plan for {where} - packs: {', '.join(order)}\n")
    for p in plan:
        print(f"  {p.usecase:<24} {p.kind:<24} {p.name}")
    print(f"\n{len(plan)} items. Use --output json to see full payloads.")
    if args.check:
        need_scm = product.backend == "scm"
        tokens, scm, pab = make_clients(cfg, args, need_scm=need_scm, need_pab=product.backend == "pab")
        edlp = EdlpClient(tokens, verbose=args.verbose) if product.backend == "edlp" else None
        print("\nChecking tenant for existing items...")
        for p in plan:
            try:
                if p.is_edlp:
                    ex = edlp.find(p.kind, p.name)
                elif p.kind in PAB_APP_KINDS:
                    ex = pab.find_app(p.name, PAB_APP_KINDS[p.kind])
                elif p.kind == "dlp_data_profile":
                    ex = dlp_client(cfg, args.verbose).find_profile(p.name)
                elif p.kind == "pab_device_group":
                    ex = pab.find_device_group(p.name)
                elif p.is_pab:
                    ex = pab.find(p.kind, p.name)
                else:
                    ex = scm.find(p.kind, p.name, folder)
            except ApiError as e:
                print(f"  [!] {p.kind:<24} {p.name}: {e}")
                continue
            print(f"  [{'=' if ex else '+'}] {p.kind:<24} {p.name}  {'exists' if ex else 'will create'}")
        if scm:
            for w in Runner(scm, None, folder).preflight(order, cases, variables):
                print(f"  WARNING: {w}")


def cmd_test(args, product):
    cfg = load_tenant(args)
    tokens, scm, pab = make_clients(cfg, args, need_scm=True, need_pab=True)
    try:
        tokens.token()
        print(f"OK   token issued for TSG {cfg['tsg_id']}")
    except AuthError as e:
        raise SystemExit(f"FAIL {e}")
    if product.backend == "scm":
        try:
            folders = scm.list_folders()
            print(f"OK   SCM config API reachable - folders: {', '.join(f.get('name', '?') for f in folders)}")
        except ApiError as e:
            raise SystemExit(f"FAIL SCM config API: {e}")
    elif product.backend == "edlp":
        try:
            pols = EdlpClient(tokens, verbose=args.verbose).list("edlp_policy")
            print(f"OK   Enterprise DLP endpoint-policies API reachable - {len(pols)} Endpoint DLP rule(s) on the tenant")
        except ApiError as e:
            raise SystemExit(f"FAIL Enterprise DLP API ({e.status}): {e}. Needs an Endpoint DLP license and a "
                             "service account with Enterprise DLP access.")
    else:
        try:
            pab.request("GET", "/policy/security", params={"limit": 1})
            print("OK   Prisma Browser policy API reachable")
        except ApiError as e:
            raise SystemExit(f"FAIL Prisma Browser API ({e.status}): {e}. Needs a Prisma Browser license, the "
                             "Policy API (Beta) enabled by the account team, and a Superuser service account.")


def _ts() -> str:
    return dt.datetime.now().strftime("%H:%M:%S")


def step(n: int, total: int, title: str) -> None:
    print(f"\n[{_ts()}] Step {n}/{total} - {title}")


def _mask(client_id: str) -> str:
    name, at, rest = (client_id or "").partition("@")
    return (name[:3] + "***" + at + rest) if name else "-"


def _do_push(scm: ScmClient, folders: list[str], desc: str, wait: bool) -> str:
    print(f"  Pushing the candidate configuration to: {', '.join(folders)}")
    print(f"  (this deploys every change waiting in SCM for those folders, including ones made in the UI)")
    job_id = scm.push(folders, desc)
    print(f"  [{_ts()}] push job {job_id or '(no id returned)'} started - progress below, about 2-10 minutes")
    if wait and job_id:
        res = str(scm.wait_for_job(job_id).get("result_str", "")).upper()
        print(f"  [{_ts()}] push finished: {res or 'unknown'}"
              + ("" if res == "OK" else " - open SCM > Configuration > Push Status for the reason"))
        return f"job {job_id} -> {res}"
    return f"job {job_id} (not waited)"


def _do_publish(pab: PabClient, desc: str) -> str:
    print("  Publishing the Prisma Browser draft (creates a new active policy version)...")
    try:
        ok = pab.publish(desc)
        print(f"  [{_ts()}] published - the new rules are live for users in scope" if ok else
              "  nothing to publish - the draft had no changes.\n"
              "  Committing does not create rules. To create and commit policies run 'apply'\n"
              "  (GUI: 'Push and commit').")
        return "published" if ok else "nothing to publish"
    except ApiError as e:
        print(f"  [!] publish failed: {e}")
        return f"publish failed: {e}"


def cmd_apply(args, product):
    cases, cfg, order, variables, folder, plan = context(args, product)
    tenant = cfg.get("_name")
    is_access = product.backend == "scm"
    is_pab, is_edlp = product.backend == "pab", product.backend == "edlp"
    push_folders = split_list(args.push_folders) if is_access else []
    push_folders = push_folders or cfg.get("push_folders") or push_targets(folder)
    from collections import Counter
    kinds = Counter(p.kind for p in plan)
    from .engine import KIND_LABEL

    print("=" * 72)
    committing = args.push if is_access else (not args.no_publish if is_pab else False)
    title = "push and commit" if committing else "push (no commit)"
    print(f" {product.name} - {title:<28}{dt.datetime.now():%Y-%m-%d %H:%M:%S}")
    print("=" * 72)
    print(f" Tenant    : {tenant}   TSG {cfg.get('tsg_id')}   client {_mask(cfg.get('client_id', ''))}")
    print(f" Packs     : {', '.join(order)}")
    print(f" Items     : {len(plan)}  (" + ", ".join(f"{n} {KIND_LABEL.get(k, k).lower()}" for k, n in kinds.items()) + ")")
    if getattr(args, "only", None):
        print(f" Selection : only the ticked items (plus objects they need)")
    if is_access:
        print(f" Folder    : {folder_label(folder)}" + (f"  (API name '{folder}')" if folder_label(folder) != folder else ""))
        print(f" Then      : {'push to ' + ', '.join(push_folders) if args.push else 'no push - changes stay in the SCM candidate config'}")
    elif is_pab:
        print(f" Rule mode : {variables.get('pab_mode')}")
        print(f" Then      : {'leave in the Prisma Browser draft' if args.no_publish else 'publish the Prisma Browser draft'}")
    else:
        print(" Then      : rules land in the Endpoint DLP rulebase; pushing them to the agents is done in SCM")
        print("             (Endpoint DLP Policy > Push Policies) - the public API has no push call")
    dry = bool(getattr(args, "dry_run", False))
    if dry:
        print(" Preview   : compare with the tenant only - nothing is written")
    else:
        print(f" Existing  : {'rewrite every rule' if args.update else 'update only the rules that changed'}")
        confirm("Proceed?", args.yes)

    total = 4 if is_access else 3
    step(1, total, "connecting")
    tokens, scm, pab = make_clients(cfg, args, need_scm=is_access, need_pab=is_pab)
    edlp = EdlpClient(tokens, verbose=args.verbose) if is_edlp else None
    tokens.token()
    print(f"  signed in to TSG {cfg.get('tsg_id')} with the service account")
    if is_access:
        folder = resolve_folder(scm, folder)
    dlp = DlpClient(tokens, base=cfg.get("dlp_base", DLP_BASE), verbose=args.verbose) \
        if any(p.kind == "dlp_data_profile" for p in plan) or product.backend in ("pab", "edlp") else None
    runner = Runner(scm, pab, folder, update=args.update, continue_on_error=not args.stop_on_error, edlp=edlp, dlp=dlp)
    runner.dry = dry

    warnings: list[str] = []
    if is_access:
        step(2, total, "preflight: checking the profiles and data profiles the packs reference exist")
        warnings = runner.preflight(order, cases, variables)
        for w in warnings:
            print(f"  WARNING: {w}")
        if not warnings:
            print("  all referenced profiles found")
        if warnings and args.strict:
            raise SystemExit("Preflight warnings with --strict; aborting before changes.")

    step(2 if not is_access else 3, total,
         f"creating {len(plan)} items " + (f"in folder '{folder}'" if is_access else
                                           "in Prisma Browser (draft)" if is_pab else "in the Endpoint DLP rulebase"))
    rule_ids = runner.apply(plan)
    failed = [r for r in runner.results if r.action == "failed"]
    if dry:
        from collections import Counter as _C
        n = _C(r.action for r in runner.results)
        print(f"\n Preview: {n['would-create']} new, {n['would-update']} changed, {n['exists']} unchanged"
              + (f", {len(failed)} could not be checked" if failed else ""))
        print("PREVIEW-JSON: " + json.dumps([{"name": r.name, "kind": r.kind, "label": KIND_LABEL.get(r.kind, r.kind),
                                               "action": r.action, "detail": r.detail} for r in runner.results]))
        return
    desc = f"POV {product.name}: {', '.join(order)}"
    deploy = "not requested"

    if is_access:
        step(4, total, "ordering rules and pushing")
        if rule_ids and not args.no_move:
            if getattr(args, "only", None):
                # partial push: re-order every POV rule that exists, so a single rule never lands
                # above the block rules it should sit below
                print("  partial selection: re-ordering every POV rule already on the tenant")
                rule_ids = runner.existing_rule_ids(args.full_plan)
            names = {r.obj_id: r.name for r in runner.results if r.obj_id}
            if getattr(args, "only", None):
                for p in args.full_plan:
                    if p.is_rule:
                        try:
                            ex = scm.find(p.kind, p.name, folder)
                        except ApiError:
                            ex = None
                        if ex:
                            names[ex.get("id", "")] = p.name
            runner.move_rules_to_top(rule_ids, names)
        elif args.no_move:
            print("  rules left where SCM created them (bottom of the pre-rulebase) - --no-move")
        if args.push:
            if failed and not args.push_anyway:
                deploy = "skipped (failures)"
                print(f"  NOT pushing: {len(failed)} item(s) failed. Fix them and run again "
                      "(existing items are skipped), or push anyway with --push-anyway.")
            else:
                deploy = _do_push(scm, push_folders, desc, wait=not args.no_wait)
        else:
            print("  not committing (you chose Push) - the changes wait in SCM's candidate config.\n"
                  "  To make them live: 'Push and commit' (existing items are skipped), or Push Config in SCM.")
    elif is_edlp:
        step(3, total, "pushing to the agents")
        deploy = "push to agents in SCM (no API)"
        if any(r.action in ("created", "updated") for r in runner.results):
            print("  The rules are saved in the Endpoint DLP rulebase. To send them to the Prisma Access Agents:")
            print("  SCM > Endpoint DLP Policy > Push Policies (the public API has no push call yet).")
        else:
            print("  nothing new was created, so there is nothing to push.")
    else:
        step(3, total, "publishing")
        changed = any(r.action in ("created", "updated") for r in runner.results)
        if changed and not failed:
            print("  grouping the POV rules into sections by control type...")
            runner.arrange_sections(getattr(args, "full_plan", None) or plan)
        if args.no_publish:
            deploy = "left in draft (--no-publish)"
            print("  not committing (you chose Push) - the rules wait in the Prisma Browser draft.\n"
                  "  To make them live: 'Push and commit', or publish the draft in the Prisma Browser console.")
        elif failed and not args.publish_anyway:
            deploy = "draft not published (failures)"
            print(f"  NOT publishing: {len(failed)} item(s) failed. Fix them and run again, "
                  "or publish anyway with --publish-anyway.")
        elif changed:
            deploy = _do_publish(pab, desc)
        else:
            deploy = "no changes"
            print("  nothing changed (every rule already matches the pack and Variables), so there is nothing to publish.")

    report = write_report(
        Path(args.report_dir) / f"{tenant}-{product.key}-{dt.datetime.now():%Y%m%d-%H%M%S}.md",
        tenant, folder if is_access else ("Prisma Browser" if is_pab else "Endpoint DLP"), order, cases, variables,
        runner.results,
        warnings, deploy)
    print("\n" + "=" * 72)
    print(f" Result  ({dt.datetime.now():%H:%M:%S})")
    print("=" * 72)
    print(runner.summary_table())
    print(f"\n Deploy : {deploy}")
    print(f" Report : {report}  (includes the demo script)")
    if failed:
        print(f"\n {len(failed)} item(s) failed - see the 'likely cause' lines above. Fix and run again;")
        print(" items already created are skipped, so a re-run only retries what failed.")
    else:
        rules_made = [r for r in runner.results if r.kind.endswith("_rule") and r.action in ("created", "updated")]
        if is_access and not any(p.kind.endswith("_rule") for p in plan):
            print("\n NOTE   : this selection contained NO security rules - only shared objects (tags, URL")
            print("          categories, profiles). Nothing will show in the Security Policy rulebase.")
            print("          Tick Internet security / GenAI / DLP / ZTNA / Decryption to create rules.")
        if is_access and not args.push and (rules_made or any(r.action == "created" for r in runner.results)):
            print("\n NOTE   : NOT COMMITTED. The items are in the SCM candidate config of folder "
                  f"'{folder_label(folder)}' and are not live yet.")
            print("          Use 'Push and commit' to make them live, or Push Config in SCM.")
        print("\n Next   : open the Demo script tab (or the report) and walk through the tests.")
    print_checklist(order, cases, variables)
    if failed:
        sys.exit(2)


def print_checklist(order, cases, variables) -> None:
    """Steps the packs need that have no public API (ADEM app tests, notifications, ...)."""
    from .engine import render
    steps = [(k, c) for k in order for c in cases[k].checklist]
    if not steps:
        return
    print("\n" + "=" * 72)
    print(" Manual steps in SCM (no public API for these) - see the Demo script tab for detail")
    print("=" * 72)
    for i, (k, c) in enumerate(steps, 1):
        c = render(c, variables)
        print(f"  {i:>2}. {c.get('title')}   [{k}]")
        if c.get("where"):
            print(f"      where : {c['where']}")
        for line in c.get("settings") or []:
            print(f"      - {line}")


def cmd_push(args, product):
    print("Note: 'push' only deploys changes already in the SCM candidate config; it creates no policies.\n"
          "      To create and commit policies run 'apply --push' (GUI: 'Push and commit').\n")
    cfg = load_tenant(args)
    folder = api_folder(args.folder or cfg.get("folder") or DEFAULT_FOLDER)
    push_folders = split_list(args.push_folders) or cfg.get("push_folders") or push_targets(folder)
    confirm(f"Push candidate config on TSG {cfg.get('tsg_id')} to {', '.join(push_folders)}?", args.yes)
    _, scm, _ = make_clients(cfg, args, need_scm=True, need_pab=False)
    _do_push(scm, push_folders, args.description, wait=not args.no_wait)


def cmd_publish(args, product):
    cfg = load_tenant(args)
    confirm(f"Publish the Prisma Browser draft on TSG {cfg.get('tsg_id')}?", args.yes)
    _, _, pab = make_clients(cfg, args, need_scm=False, need_pab=True)
    _do_publish(pab, args.description)


def cmd_cleanup(args, product):
    cases, cfg, order, variables, folder, plan = context(args, product)
    is_access = product.backend == "scm"
    is_pab = product.backend == "pab"
    print(f"{product.name} | tenant: {cfg.get('_name')}  TSG: {cfg.get('tsg_id')}")
    print(f"Will DELETE up to {len(plan)} items from packs: {', '.join(order)}")
    confirm("Delete these POV items?", args.yes)
    tokens, scm, pab = make_clients(cfg, args, need_scm=is_access, need_pab=is_pab)
    if is_access:
        folder = resolve_folder(scm, folder)
    runner = Runner(scm, pab, folder,
                    edlp=EdlpClient(tokens, verbose=args.verbose) if product.backend == "edlp" else None,
                    dlp=DlpClient(tokens, base=cfg.get("dlp_base", DLP_BASE), verbose=args.verbose))
    print(f"\n[{_ts()}] Deleting {len(plan)} item(s) - rules first, then the objects they used")
    runner.cleanup(plan, prefix=str(variables.get("prefix") or "") or None)
    if is_pab and not getattr(args, "only", None):
        runner.cleanup_legacy_apps(str(variables.get("prefix") or ""))
    if is_pab:
        # POV sections: only empty ones are deleted, so this is safe with a partial selection (the GUI always sends one)
        runner.cleanup_sections(getattr(args, "full_plan", None) or plan)
    if is_access and args.push:
        push_folders = split_list(args.push_folders) or cfg.get("push_folders") or push_targets(folder)
        _do_push(scm, push_folders, "POV cleanup", wait=not args.no_wait)
    if is_pab and (any(r.action == "deleted" for r in runner.results) or runner.sections_deleted) and not args.no_publish:
        _do_publish(pab, "POV cleanup")
    print("\n Result")
    print(runner.summary_table())


def cmd_export(args, product):
    from .export import export_xlsx
    cases, cfg, order, variables, folder, plan = context(args, product)
    out = export_xlsx(product.key, product.name, cases, order, variables, plan, Path(args.file))
    print(f"Wrote {out} ({len(plan)} items)")


# --------------------------------------------------------------------------- parser
def build_parser(product: Product) -> argparse.ArgumentParser:
    is_access = product.backend == "scm"
    is_pab = product.backend == "pab"
    ap = argparse.ArgumentParser(prog=product.prog,
                                 description=f"Push {product.name} POV demo policies")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--config", default=str(DEFAULT_CONFIG), help="tenants file (default tenants.yaml)")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every API call")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, uc=True):
        p.add_argument("-t", "--tenant", help="tenant name from tenants.yaml (else env vars)")
        if uc:
            p.add_argument("-u", "--usecase", action="append", help="pack(s), comma separated, or 'all'")
            p.add_argument("--var", action="append", metavar="KEY=VALUE",
                           help="override a variable (YAML value, e.g. groups='[a,b]')")
            p.add_argument("--no-deps", action="store_true", help="don't auto-include depends_on packs")
            p.add_argument("--only", action="append", metavar="NAME",
                           help="only these items (rule/object names, comma separated, * wildcards). "
                                "Objects the picked rules need are added automatically (not for cleanup)")
            if is_pab:
                p.add_argument("--mode", choices=["active", "monitor", "disabled"],
                               help="rule mode for all rules (sets pab_mode)")
        if is_access:
            p.add_argument("--folder", help="SCM folder: 'Prisma Access' (default), 'Mobile Users Container' or "
                                            "'Remote Networks' (UI or API names accepted)")

    sub.add_parser("list", help="list available packs")
    p = sub.add_parser("show", help="describe a pack")
    p.add_argument("usecase_name")

    p = sub.add_parser("plan", help="render what would be created (offline unless --check)")
    common(p)
    p.add_argument("--check", action="store_true", help="also query the tenant for existing items")
    p.add_argument("--output", choices=["table", "json"], default="table")

    p = sub.add_parser("export", help="write the rendered policy to an Excel workbook")
    common(p)
    p.add_argument("--file", default=f"{product.key}-policy.xlsx")

    p = sub.add_parser("test", help="verify credentials and API reachability")
    common(p, uc=False)

    p = sub.add_parser("apply", help="create the selected packs on the tenant")
    common(p)
    p.add_argument("--update", action="store_true", help="overwrite existing items with pack content")
    p.add_argument("--stop-on-error", action="store_true")
    p.add_argument("--report-dir", default="runs")
    p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    if is_access:
        p.add_argument("--push", action="store_true", help="push config after apply")
        p.add_argument("--push-folders", action="append", help="folders to push")
        p.add_argument("--push-anyway", action="store_true", help="push even if some items failed")
        p.add_argument("--no-wait", action="store_true", help="don't wait for the push job")
        p.add_argument("--no-move", action="store_true", help="leave new rules at bottom of rulebase")
        p.add_argument("--strict", action="store_true", help="abort if preflight finds missing references")
    elif is_pab:
        p.add_argument("--no-publish", action="store_true", help="leave changes in the draft")
        p.add_argument("--publish-anyway", action="store_true", help="publish even if some items failed")
        p.add_argument("--dry-run", action="store_true",
                       help="preview: compare with the tenant and list what would be created or updated, change nothing")

    if is_access:
        p = sub.add_parser("push", help="push the candidate config")
        common(p, uc=False)
        p.add_argument("--push-folders", action="append")
        p.add_argument("--description", default="POV policy push")
        p.add_argument("--no-wait", action="store_true")
        p.add_argument("-y", "--yes", action="store_true")
    elif is_pab:
        p = sub.add_parser("publish", help="publish the Prisma Browser draft")
        common(p, uc=False)
        p.add_argument("--description", default="POV Prisma Browser publish")
        p.add_argument("-y", "--yes", action="store_true")

    p = sub.add_parser("dlp-profiles", help="list the tenant's Enterprise DLP data profiles (name and ID)")
    common(p, uc=False)

    if product.backend == "edlp":
        p = sub.add_parser("inspect", help="read-only: show the Endpoint DLP rules and peripherals on the tenant "
                                           "as raw JSON (to check the API format)")
        common(p, uc=False)

    p = sub.add_parser("cleanup", help="delete items defined by the selected packs")
    common(p)
    p.add_argument("-y", "--yes", action="store_true")
    if is_access:
        p.add_argument("--push", action="store_true")
        p.add_argument("--push-folders", action="append")
        p.add_argument("--no-wait", action="store_true")
    elif is_pab:
        p.add_argument("--no-publish", action="store_true")
    return ap


HANDLERS = {"list": cmd_list, "show": cmd_show, "plan": cmd_plan, "test": cmd_test, "apply": cmd_apply,
            "push": cmd_push, "publish": cmd_publish, "cleanup": cmd_cleanup, "export": cmd_export,
            "dlp-profiles": lambda a, p: cmd_dlp_profiles(a, p), "inspect": lambda a, p: cmd_inspect(a, p)}


def main(argv=None, product: str = "access"):
    prod = PRODUCTS[product]
    args = build_parser(prod).parse_args(argv)
    try:
        HANDLERS[args.cmd](args, prod)
    except AuthError as e:
        raise SystemExit(f"Authentication failed: {e}")
    except KeyboardInterrupt:
        raise SystemExit("Interrupted.")
