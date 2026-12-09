#!/usr/bin/env python3
"""Local web GUI for the Prisma Access / Prisma Browser POV tools.

    python gui.py            -> opens http://127.0.0.1:8765
    python gui.py --port 9000 --no-browser
    python gui.py --host 0.0.0.0 --no-browser      (containers / LAN)

Binds to localhost unless --host / POV_GUI_HOST says otherwise. Sign-in: on a non-local address (or
once an account exists) a username/password sign-in page protects everything. The first visit shows a
"create account" page; the account is stored as a salted hash in <data>/auth.json (POV_DATA, default
./data). Headless alternative: POV_GUI_USER + POV_GUI_PASSWORD. Uses the same packs, tenants file and
engine as the CLIs.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import sys
import threading
import time
import traceback
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import yaml

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from povpush import __version__  # noqa: E402
from povpush.cli import (DEFAULT_CONFIG, DEFAULT_FOLDER, PRODUCTS, SELECTABLE_FOLDERS,  # noqa: E402
                         api_folder, folder_label, load_tenant, main as cli_main, tenant_variables,
                         tsg_from_client_id)
from povpush.auth import AuthError, TokenProvider  # noqa: E402
from povpush.clients import ApiError, CieClient, DlpClient, PabClient, ScmClient  # noqa: E402
from povpush.engine import (build_plan, load_usecases, merged_variables, resolve_order,  # noqa: E402
                            select_items)
from povpush import webauth  # noqa: E402

# Where runs/ and exports/ live. Normally next to this file; an installed update runs from /app/data/app/<version>
# and the launcher points this back at /app so reports stay in the mounted volumes.
WORK = Path(os.environ.get("POV_WORK") or ROOT)
INDEX = ROOT / "gui" / "index.html"
LOGO = ROOT / "gui" / "logo.svg"
ALLOWED_DOWNLOAD_DIRS = [WORK / "runs", WORK / "exports"]

DATA_DIR = Path(os.environ.get("POV_DATA") or ROOT / "data")
AUTH = webauth.AuthStore(DATA_DIR)
SESSIONS = webauth.Sessions(DATA_DIR / "sessions.json")
LIMITER = webauth.RateLimiter()
REQUIRE_AUTH = True   # set in main(): required on non-local addresses or once an account exists
JOBS: dict[str, dict] = {}
RUN_LOCK = threading.Lock()


# --------------------------------------------------------------------------- helpers
def read_tenants() -> dict:
    if not DEFAULT_CONFIG.exists():
        return {}
    return (yaml.safe_load(DEFAULT_CONFIG.read_text()) or {}).get("tenants", {}) or {}


class GuiState:
    """Tenants saved from the GUI and per-tenant variable edits, kept in <data>/gui-state.json (0600).
    Survives container rebuilds; secrets are never sent back to the browser."""
    NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()

    def load(self) -> dict:
        try:
            d = json.loads(self.path.read_text())
        except (OSError, ValueError):
            d = {}
        d.setdefault("tenants", {})
        d.setdefault("overrides", {})
        return d

    def _save(self, d: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d, indent=2))
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)

    def save_tenant(self, req: dict) -> str:
        name = (req.get("name") or "").strip()
        if not self.NAME_RE.match(name):
            raise ValueError("Tenant name: 1-40 letters, digits, dot, dash or underscore, starting with a letter or digit.")
        if name in read_tenants():
            raise ValueError(f"'{name}' is already defined in tenants.yaml - pick another name.")
        cid = (req.get("client_id") or "").strip()
        if not cid:
            raise ValueError("Enter the client ID.")
        with self.lock:
            d = self.load()
            old = d["tenants"].get(name, {})
            secret = req.get("client_secret") or old.get("client_secret", "")
            if not secret:
                raise ValueError("Enter the client secret.")
            tsg = (req.get("tsg_id") or "").strip() or tsg_from_client_id(cid)
            if not tsg:
                raise ValueError("This client ID has no TSG in it - enter the TSG ID.")
            d["tenants"][name] = {"client_id": cid, "client_secret": secret, "tsg_id": tsg,
                                  "folder": api_folder(req.get("folder") or old.get("folder") or DEFAULT_FOLDER),
                                  "push_folders": req.get("push_folders") or old.get("push_folders") or [],
                                  "saved": time.strftime("%Y-%m-%d %H:%M")}
            self._save(d)
        return name

    def delete_tenant(self, name: str) -> dict | None:
        """Remove the saved tenant (credentials) and its variable edits. Returns the removed entry."""
        with self.lock:
            d = self.load()
            gone = d["tenants"].pop(name, None)
            d["overrides"].pop(name, None)
            self._save(d)
            for leftover in (self.path.with_suffix(".tmp"),):   # no stale copy of the old file stays behind
                leftover.unlink(missing_ok=True)
        return gone

    def set_overrides(self, tenant: str, product: str, values: dict) -> None:
        with self.lock:
            d = self.load()
            d["overrides"].setdefault(tenant or "__manual__", {})[product] = values
            self._save(d)


STATE = GuiState(DATA_DIR / "gui-state.json")


def _shred(path: Path) -> None:
    """Overwrite a file with zeros before deleting it, so the old bytes are not left on disk."""
    try:
        size = path.stat().st_size
        with open(path, "r+b") as f:
            f.write(b"\0" * size)
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    path.unlink(missing_ok=True)


def run_history(tenant: str, product: str, limit: int = 8) -> list[dict]:
    """Earlier GUI runs for one tenant and product, newest first, from the job logs in runs/: when, what, result
    counts, where it was deployed and the report file."""
    entry = STATE.load()["tenants"].get(tenant) or read_tenants().get(tenant) or {}
    marks = [m for m in (tenant, str(entry.get("tsg_id") or "")) if m]
    out: list[dict] = []
    files = sorted((WORK / "runs").glob(f"gui-*-{product}-*.log"), reverse=True) if (WORK / "runs").is_dir() else []
    for f in files[:200]:
        if f.name.endswith("-preview.log"):     # the preview shown before a push is not a run
            continue
        try:
            text = f.read_text(errors="ignore")
        except OSError:
            continue
        if not any(m in text for m in marks):
            continue
        m = re.match(r"gui-(\d{8})-(\d{6})-[^-]+-(\w+)\.log$", f.name)
        when = f"{m.group(1)[:4]}-{m.group(1)[4:6]}-{m.group(1)[6:]} {m.group(2)[:2]}:{m.group(2)[2:4]}" if m else ""
        code = re.search(r"\[exit (-?\d+)\]\s*$", text)
        counts = {k: len(re.findall(rf"^\s+\[{re.escape(sym)}\] \(", text, re.M))
                  for k, sym in (("created", "+"), ("updated", "~"), ("kept", "="), ("deleted", "-"),
                                 ("failed", "!"), ("to create", "?"))}
        dep = re.search(r"^ Deploy\s*:\s*(.+)$", text, re.M)
        rep_ = re.findall(r"(?:Report \+ demo script: |Wrote |Report\s*:\s*)(\S+\.(?:md|xlsx))", text)
        packs = re.search(r"-u (\S+)", text)
        out.append({"when": when, "command": m.group(3) if m else "", "status":
                    "done" if code and code.group(1) == "0" else "partial" if code and code.group(1) == "2" else "failed",
                    "counts": {k: v for k, v in counts.items() if v}, "deploy": dep.group(1).strip() if dep else "",
                    "packs": packs.group(1).split(",") if packs else [], "log": str(f),
                    "report": rep_[-1] if rep_ else ""})
        if len(out) >= limit:
            break
    return out


def wipe_tenant(name: str) -> dict:
    """Delete everything the POV Runner holds about one saved tenant: its credentials and variable edits
    (gui-state.json), its run reports and job logs (runs/), its Excel exports (exports/) and the job logs kept in
    memory. A file belongs to the tenant when its name starts with the tenant name or it mentions the tenant's
    name with its TSG ID or client ID. Nothing on the tenant itself is changed."""
    entry = STATE.load()["tenants"].get(name)
    if entry is None:
        raise ValueError(f"'{name}' is not a tenant saved in the POV Runner"
                         + (" (it comes from tenants.yaml - remove it there)" if name in read_tenants() else ""))
    marks = [m for m in (str(entry.get("tsg_id") or ""), str(entry.get("client_id") or "")) if len(m) >= 6]
    files = 0
    for folder in (WORK / "runs", WORK / "exports"):
        for f in folder.glob("*") if folder.is_dir() else []:
            if not f.is_file():
                continue
            mine = f.name.startswith(name + "-") or f.name.startswith(name + ".")
            if not mine and f.suffix.lower() in (".md", ".log", ".txt", ".json", ".csv") and f.stat().st_size < 20_000_000:
                try:
                    text = f.read_text(errors="ignore")
                except OSError:
                    text = ""
                mine = any(m in text for m in marks)
            if mine:
                _shred(f)
                files += 1
    jobs = [j for j, v in JOBS.items() if any(m and m in str(v.get("log", "")) for m in marks + [name])]
    for j in jobs:
        JOBS.pop(j, None)
    STATE.delete_tenant(name)
    return {"files": files, "jobs": len(jobs)}


def tenant_summary() -> list[dict]:
    out = []
    for name, t in read_tenants().items():
        secret_ok = bool(t.get("client_secret") or os.environ.get(t.get("client_secret_env") or "", ""))
        tsg = str(t.get("tsg_id") or tsg_from_client_id(t.get("client_id", "")) or "?")
        out.append({"name": name, "tsg_id": tsg, "folder": api_folder(t.get("folder") or DEFAULT_FOLDER),
                    "push_folders": t.get("push_folders") or [], "secret_available": secret_ok,
                    "secret_env": t.get("client_secret_env", ""), "source": "file",
                    "client_id": t.get("client_id", "")})
    for name, t in STATE.load()["tenants"].items():
        out.append({"name": name, "tsg_id": t.get("tsg_id", "?"), "folder": api_folder(t.get("folder") or DEFAULT_FOLDER),
                    "push_folders": t.get("push_folders") or [], "secret_available": True,
                    "secret_env": "", "source": "saved", "client_id": t.get("client_id", ""),
                    "saved": t.get("saved", "")})
    return out


def packs_meta(product_key: str) -> list[dict]:
    prod = PRODUCTS[product_key]
    out = []
    for k, uc in load_usecases(prod.packs_dir).items():
        out.append({
            "key": k, "title": uc.title, "description": uc.description, "depends_on": uc.depends_on,
            "prerequisites": uc.prerequisites, "variables": uc.variables, "demo": uc.demo,
            "checklist": uc.checklist,
            "items": [{"kind": o["kind"], "name": o["body"].get("name"), "when": o.get("when"),
                       "desc": str(o["body"].get("description") or ""),
                       "section": re.sub(r"\s*-\s*\$\{prefix\}$", "", str(o.get("section") or ""))}
                      for o in uc.objects],
        })
    return out


class Tee(io.TextIOBase):
    def __init__(self, job):
        self.job = job

    def write(self, s):
        self.job["log"] += s
        return len(s)


def creds_for(req: dict) -> dict:
    """Credentials for a request: a saved tenant, a tenants.yaml tenant, or manual fields."""
    name = req.get("tenant") or ""
    saved = STATE.load()["tenants"].get(name)
    if saved:
        return saved
    if name and name in read_tenants():
        class _A:
            tenant = name
            config = str(DEFAULT_CONFIG)
        return load_tenant(_A())
    c = req.get("creds") or {}
    cid = (c.get("client_id") or "").strip()
    return {"client_id": cid, "client_secret": c.get("client_secret") or "",
            "tsg_id": (c.get("tsg_id") or "").strip() or tsg_from_client_id(cid)}


def list_folders(req: dict) -> dict:
    """Prisma Access folders of the tenant; only the folders POV policy may go to are selectable."""
    cfg = creds_for(req)
    if not (cfg.get("client_id") and cfg.get("client_secret") and cfg.get("tsg_id")):
        raise ValueError("Enter or save the tenant's credentials first.")
    scm = ScmClient(TokenProvider(cfg["client_id"], cfg["client_secret"], cfg["tsg_id"]))
    raw = scm.list_folders()
    seen, out = set(), []
    for f in raw:
        name = f.get("name") or ""
        api = api_folder(name)
        if not name or api in seen:
            continue
        seen.add(api)
        out.append({"name": api, "label": folder_label(api), "selectable": api in SELECTABLE_FOLDERS,
                    "push": SELECTABLE_FOLDERS.get(api, []), "parent": f.get("parent") or ""})
    for api, push in SELECTABLE_FOLDERS.items():   # a deployment not set up yet: listed, not selectable
        if api not in seen:
            out.append({"name": api, "label": folder_label(api) + " (not set up on this tenant)",
                        "selectable": False, "push": push, "parent": ""})
    return {"folders": out, "default": DEFAULT_FOLDER}


def pab_identity(req: dict) -> dict:
    """Who Prisma Browser rules can target, and where its identities come from.

    Users and groups come from Prisma Browser itself (a rule's scope needs their 0UR/0UG IDs). The sign-in directory
    is not exposed by any API, so it is inferred: the CIE directory holding Prisma Browser's synced (sso) groups.
    Other groups of that directory are returned as 'not synced' - they must be enabled for Prisma Browser first."""
    cfg = creds_for(req)
    if not (cfg.get("client_id") and cfg.get("client_secret") and cfg.get("tsg_id")):
        raise ValueError("Enter or save the tenant's credentials first.")
    tokens = TokenProvider(cfg["client_id"], cfg["client_secret"], cfg["tsg_id"])
    pab = PabClient(tokens)
    out: dict = {"groups": [], "users": [], "directory": None, "directory_type": None, "auth_profiles": [],
                 "unsynced_groups": [], "notes": []}
    try:
        out["groups"] = [{"id": g["id"], "name": g.get("name", g["id"]), "provider": g.get("provider", "")}
                         for g in pab.list_user_groups()]
        out["users"] = [{"id": u["id"], "name": u.get("name") or u.get("email") or u["id"], "email": u.get("email", ""),
                         "provider": u.get("provider", "")} for u in pab.list_users()
                        if str(u.get("status", "active")).lower() != "suspended"]
    except ApiError as e:
        raise ValueError(f"Prisma Browser API: HTTP {e.status} - {str(e)[:160]}")
    try:   # SCM authentication profiles that use the Cloud Identity Engine / an IdP
        scm = ScmClient(tokens)
        seen = set()
        for folder in ("All", "Mobile Users", "Prisma Access"):
            for ap in (scm.request("GET", "/config/identity/v1/authentication-profiles",
                                   params={"folder": folder, "limit": 200}) or {}).get("data") or []:
                if ap.get("id") in seen:
                    continue
                seen.add(ap.get("id"))
                m = ap.get("method") or {}
                kind = "Cloud Identity Engine" if "cloud" in m else "SAML" if "saml_idp" in m else next(iter(m), "?")
                out["auth_profiles"].append({"name": ap.get("name"), "folder": ap.get("folder"), "type": kind})
    except ApiError as e:
        out["notes"].append(f"authentication profiles not readable (HTTP {e.status})")
    try:   # infer the sign-in directory from the synced groups
        cie = CieClient(tokens)
        sso = {g["name"].lower() for g in out["groups"] if g["provider"] == "sso"}
        best = None
        for d in cie.domains():
            dom = d.get("domain")
            groups = cie.groups(dom, limit=20000)
            names = {str(g.get("Common-Name") or g.get("name") or g.get("Name") or "").lower(): g for g in groups}
            hits = len(sso & set(names))
            if hits and (not best or hits > best[0]):
                best = (hits, dom, d.get("type"), names)
        if best:
            _, out["directory"], out["directory_type"], names = best
            out["unsynced_groups"] = sorted(str(g.get("Common-Name") or g.get("name") or g.get("Name"))
                                            for n, g in names.items() if n and n not in sso)[:300]
        elif sso:
            out["notes"].append("could not match Prisma Browser's groups to a Cloud Identity Engine directory")
    except ApiError as e:
        out["notes"].append(f"Cloud Identity Engine not readable (HTTP {e.status})")
    return out


def list_dlp_profiles(req: dict) -> dict:
    """Enterprise DLP data profiles of the tenant (id + name), for the DLP profile pickers."""
    cfg = creds_for(req)
    if not (cfg.get("client_id") and cfg.get("client_secret") and cfg.get("tsg_id")):
        raise ValueError("Enter or save the tenant's credentials first.")
    try:
        profiles = DlpClient(TokenProvider(cfg["client_id"], cfg["client_secret"], cfg["tsg_id"])).list_data_profiles()
    except ApiError as e:
        raise ValueError(f"Enterprise DLP API: HTTP {e.status} - the service account may not have DLP access")
    return {"profiles": [{"id": str(p.get("id")), "name": str(p.get("name") or p.get("id"))} for p in profiles]}


def is_rule(kind: str) -> bool:
    return kind.endswith("_rule") or kind.endswith("_policy")


def selection(plan, exclude: list[str]) -> dict[str, str]:
    """name -> 'on' (picked), 'auto' (unpicked but required by a picked item) or 'off'.
    Only rules are picked; objects (profiles, apps, device groups, tags...) are pushed when a picked rule needs them."""
    excl = set(exclude)
    if any(is_rule(p.kind) for p in plan):
        excl |= {p.name for p in plan if not is_rule(p.kind)}
    if not excl:
        return {p.name: "on" for p in plan}
    picked = [p.name for p in plan if p.name not in excl]
    if not picked:
        return {p.name: "off" for p in plan}
    _, auto, _ = select_items(plan, picked, with_deps=True)
    return {p.name: ("on" if p.name not in excl else "auto" if p.name in auto else "off") for p in plan}


def build_argv(req: dict) -> list[str]:
    cmd = req["command"]
    preview = cmd == "preview"          # Push opens with a preview: apply --dry-run (compare only, write nothing)
    if preview:
        cmd = "apply"
    product = req["product"]
    backend = PRODUCTS[product].backend
    opts = req.get("options") or {}
    argv: list[str] = []
    if cmd == "check":
        argv = ["plan", "--check"]
    else:
        argv = [cmd]
    if opts.get("verbose"):
        argv = ["-v"] + argv          # print every API call
    if req.get("tenant") and req["tenant"] in read_tenants():   # tenants.yaml; saved ones use env
        argv += ["-t", req["tenant"]]
    if cmd in ("check", "apply", "cleanup", "export"):
        argv += ["-u", ",".join(req.get("usecases") or [])]
        for k, v in (req.get("vars") or {}).items():
            argv += ["--var", f"{k}={json.dumps(v)}"]
        if req.get("only"):
            for name in req["only"]:
                argv += ["--only", name]
        if backend == "pab" and opts.get("mode"):
            argv += ["--mode", opts["mode"]]
    if backend == "scm" and opts.get("folder") and cmd not in ("test", "inspect"):
        argv += ["--folder", opts["folder"]]
    if cmd in ("apply", "cleanup", "push", "publish"):
        argv.append("-y")
    if cmd == "apply":
        if opts.get("update"):
            argv.append("--update")
        if backend == "scm" and opts.get("push"):
            argv.append("--push")
            for pf in opts.get("push_folders") or []:
                argv += ["--push-folders", pf]
        if backend == "pab" and opts.get("no_publish"):
            argv.append("--no-publish")
        argv += ["--report-dir", str(WORK / "runs")]
        if preview:
            argv.append("--dry-run")
    if cmd == "cleanup":
        if backend == "scm" and opts.get("push"):
            argv.append("--push")
            for pf in opts.get("push_folders") or []:
                argv += ["--push-folders", pf]
        if backend == "pab" and opts.get("no_publish"):
            argv.append("--no-publish")
    if cmd == "export":
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", str(req.get("tenant") or "pov")).strip(".-") or "pov"
        name = f"{safe}-{product}-policy.xlsx"          # tenant name from the request: no path parts
        argv += ["--file", str(WORK / "exports" / name)]
    return argv


def run_job(job_id: str, req: dict):
    job = JOBS[job_id]
    creds = req.get("creds") or {}
    saved_t = STATE.load()["tenants"].get(req.get("tenant") or "")
    if saved_t:
        creds = saved_t
    env_keys = {"SCM_TSG_ID": creds.get("tsg_id"), "SCM_CLIENT_ID": creds.get("client_id"),
                "SCM_CLIENT_SECRET": creds.get("client_secret"),
                "SCM_TENANT_NAME": req.get("tenant") if saved_t else ("manual" if creds else None)}
    with RUN_LOCK:
        saved = {k: os.environ.get(k) for k in env_keys}
        try:
            for k, v in env_keys.items():
                if v:
                    os.environ[k] = str(v)
            argv = build_argv(req)
            shown = " ".join(a if "secret" not in a.lower() else "***" for a in argv)
            job["log"] += f"$ {PRODUCTS[req['product']].prog} {shown}\n\n"
            tee = Tee(job)
            code = 0
            with contextlib.redirect_stdout(tee), contextlib.redirect_stderr(tee):
                try:
                    cli_main(argv, product=req["product"])
                except SystemExit as e:
                    code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
                    if isinstance(e.code, str):
                        print(e.code)
                except Exception:  # noqa: BLE001
                    code = 1
                    traceback.print_exc()
            m = re.findall(r"(?:Report \+ demo script: |Wrote )(\S+\.(?:md|xlsx))", job["log"])
            if m:
                job["file"] = m[-1]
            job["exit_code"] = code
            job["status"] = "done" if code == 0 else ("partial" if code == 2 else "failed")
            try:  # keep every GUI run's output on disk for troubleshooting
                logf = WORK / "runs" / f"gui-{time.strftime('%Y%m%d-%H%M%S')}-{req['product']}-{req['command']}.log"
                logf.parent.mkdir(exist_ok=True)
                logf.write_text(job["log"] + f"\n[exit {code}]\n")
            except OSError:
                pass
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


# --------------------------------------------------------------------------- HTTP
def variable_catalog(packs_dir: Path) -> dict:
    """packs/variables.yaml for one product: {"categories": [[name, {var: desc}]...], "common": {var: desc}}."""
    try:
        cat = yaml.safe_load((packs_dir.parent / "variables.yaml").read_text()) or {}
    except (OSError, yaml.YAMLError):
        return {"categories": [], "common": {}, "key": [], "choices": {}}
    prod = cat.get(packs_dir.name) or {}
    return {"categories": [[name, {k: " ".join(str(v).split()) for k, v in (vs or {}).items()}]
                           for name, vs in prod.items()],
            "common": {k: " ".join(str(v).split()) for k, v in (cat.get("common") or {}).items()},
            "key": list((cat.get("key") or {}).get(packs_dir.name) or []),
            "choices": {k: [str(x) for x in v] for k, v in (cat.get("choices") or {}).items()}}


class Handler(BaseHTTPRequestHandler):
    server_version = "POVRunner/" + __version__

    def log_message(self, fmt, *args):  # quieter console
        pass

    timeout = 60   # seconds a client may take to send a request (slow-client protection)

    def end_headers(self):
        # security headers on every response (the GUI uses inline script/style, nothing from other origins)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # same-origin: the browser still sends its real Origin on our own form posts (with no-referrer a form
        # post carries "Origin: null", which the cross-site check below would refuse)
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                         "form-action 'self'; object-src 'none'")
        super().end_headers()

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else (json.dumps(body) if ctype == "application/json"
                                                    else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _same_origin(self) -> bool:
        """CSRF defence in depth (the session cookie is already SameSite=Strict): a browser request that names
        another site in Origin / Referer is refused."""
        origin = self.headers.get("Origin") or ""
        src = origin if origin and origin != "null" else (self.headers.get("Referer") or "")
        if not src:
            return not origin           # no Origin / Referer at all: not a browser cross-site request
        host = urlparse(src).netloc.lower()
        allowed = {(self.headers.get("Host") or "").lower(), (self.headers.get("X-Forwarded-Host") or "").lower()}
        return host in allowed - {""}

    # ---- authentication
    def _ip(self) -> str:
        # X-Forwarded-For is only believed behind a reverse proxy you set up (POV_TRUST_PROXY=1); otherwise a
        # client could send a new value with every try and step around the sign-in rate limit
        if os.environ.get("POV_TRUST_PROXY") == "1":
            fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            if fwd:
                return fwd
        return self.client_address[0]

    def _secure(self) -> bool:
        return os.environ.get("POV_TRUST_PROXY") == "1" and self.headers.get("X-Forwarded-Proto", "") == "https"

    def _auth_needed(self) -> bool:
        return REQUIRE_AUTH or AUTH.configured()

    def _user(self) -> str | None:
        if not self._auth_needed():
            return "local"
        return SESSIONS.get(webauth.cookie_value(self.headers.get("Cookie")))

    def _redirect(self, where: str, cookie: str | None = None):
        self.send_response(303)
        self.send_header("Location", where)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _html(self, code: int, page: bytes):
        self._send(code, page, "text/html; charset=utf-8")

    def _form(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(n, 16384)).decode(errors="replace")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def _auth_routes_get(self, path: str, q: dict) -> bool:
        """Handle sign-in pages. Returns True when the request was answered."""
        if path == "/healthz":
            self._send(200, b"ok", "text/plain")
            return True
        if path in ("/logo.svg", "/favicon.ico", "/favicon.svg"):   # public: shown on the sign-in pages too
            self._send(200, LOGO.read_bytes(), "image/svg+xml")
            return True
        if not self._auth_needed():
            return False
        if path == "/setup":
            if AUTH.configured():
                self._redirect("/login")
            else:
                self._html(200, webauth.setup_page())
            return True
        if path == "/login":
            if not AUTH.configured():
                self._redirect("/setup")
            else:
                self._html(200, webauth.login_page((q.get("e") or [None])[0]))
            return True
        if path == "/logout":
            SESSIONS.drop(webauth.cookie_value(self.headers.get("Cookie")))
            self._redirect("/login?e=6", webauth.session_cookie("", self._secure(), 0))
            return True
        if path == "/account":
            user = self._user()
            if not user:
                self._redirect("/login?e=1")
            elif not (DATA_DIR / "auth.json").exists():
                self._html(200, webauth.account_page(user, "This account is set by environment variables; "
                                                           "change POV_GUI_PASSWORD on the server instead."))
            else:
                self._html(200, webauth.account_page(user, tz=AUTH.timezone(), code=(q.get("e") or [None])[0]))
            return True
        if self._user():
            return False
        # not signed in
        if path.startswith("/api/"):
            self._send(401, {"error": "not signed in"})
        else:
            self._redirect("/login?e=1" if AUTH.configured() else "/setup")
        return True

    def _auth_routes_post(self, path: str) -> bool:
        if not self._auth_needed():
            return False
        ip = self._ip()
        if path == "/login":
            if LIMITER.blocked(ip):
                self._redirect("/login?e=3")
                return True
            f = self._form()
            if AUTH.verify(f.get("username", ""), f.get("password", "")):
                LIMITER.reset(ip)
                tok = SESSIONS.create(AUTH.username())
                self._redirect("/", webauth.session_cookie(tok, self._secure()))
            else:
                LIMITER.fail(ip)
                time.sleep(0.5)
                self._redirect("/login?e=2")
            return True
        if path == "/setup":
            if AUTH.configured():
                self._redirect("/login")
                return True
            f = self._form()
            err = webauth.validate_new(f.get("username", ""), f.get("password", ""), f.get("confirm", ""))
            if not err and not webauth.valid_timezone(f.get("tz", "")):
                err = "Choose a time zone from the list."
            if err:
                self._html(400, webauth.setup_page(err))
            else:
                AUTH.set(f["username"], f["password"], f["tz"])
                print(f"Account '{f['username'].strip()}' created from {ip}", flush=True)
                self._redirect("/login?e=4")
            return True
        if path == "/account/timezone":
            user = self._user()
            if not user:
                self._redirect("/login?e=1")
                return True
            tz = self._form().get("tz", "")
            if not (DATA_DIR / "auth.json").exists() or not webauth.valid_timezone(tz):
                self._html(400, webauth.account_page(user, "Choose a time zone from the list.", tz=AUTH.timezone()))
                return True
            AUTH.set_timezone(tz)
            print(f"Time zone set to {tz}", flush=True)
            self._redirect("/account?e=7")
            return True
        if path == "/account":
            user = self._user()
            if not user:
                self._redirect("/login?e=1")
                return True
            if LIMITER.blocked(ip):
                self._html(429, webauth.account_page(user, "Too many attempts. Wait a minute.", tz=AUTH.timezone()))
                return True
            f = self._form()
            if not AUTH.verify(user, f.get("current", "")):
                LIMITER.fail(ip)
                self._html(400, webauth.account_page(user, "Current password is incorrect.", tz=AUTH.timezone()))
                return True
            err = webauth.validate_new(user, f.get("password", ""), f.get("confirm", ""))
            if err:
                self._html(400, webauth.account_page(user, err, tz=AUTH.timezone()))
                return True
            AUTH.set(user, f["password"])
            SESSIONS.drop_all()
            self._redirect("/login?e=5", webauth.session_cookie("", self._secure(), 0))
            return True
        if not self._user():
            self._send(401, {"error": "not signed in"})
            return True
        return False

    MAX_BODY = 2 * 1024 * 1024   # bytes; plans, variables and demo tables are far smaller

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n < 0 or n > self.MAX_BODY:
            raise ValueError("request too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if self._auth_routes_get(u.path, q):
            return
        if u.path in ("/", "/index.html"):
            return self._send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
        if u.path == "/api/meta":
            return self._send(200, {
                "version": __version__,
                "auth": {"enabled": self._auth_needed(), "user": self._user(),
                         "can_change": (DATA_DIR / "auth.json").exists()},
                "tenants_file": str(DEFAULT_CONFIG), "tenants": tenant_summary(),
                "overrides": STATE.load()["overrides"],
                "products": {k: {"name": p.name, "backend": p.backend, "packs": packs_meta(k),
                                 "varinfo": variable_catalog(p.packs_dir)}
                             for k, p in PRODUCTS.items()},
            })
        if u.path == "/api/history":      # earlier runs for a tenant + product (Basic mode)
            return self._send(200, {"runs": run_history((q.get("tenant") or [""])[0], (q.get("product") or [""])[0])})
        if u.path == "/api/update":       # newer version on GitHub + what changed (cached for an hour)
            from povpush import updates
            updates.set_client_tz((q.get("tz") or [""])[0], (q.get("tzoff") or [None])[0])
            return self._send(200, updates.check(__version__, force=bool(q.get("force"))))
        if u.path == "/api/whatsnew":     # changes since the version this browser last saw (after an update)
            from povpush import updates
            since = (q.get("since") or ["0.0.0"])[0]
            updates.set_client_tz((q.get("tz") or [""])[0], (q.get("tzoff") or [None])[0])
            return self._send(200, {"current": __version__, "since": since, **updates.auto_update(),
                                    "changes": updates.local_changes(__version__, since, ROOT / "CHANGELOG.md")})
        if u.path == "/api/job":
            job = JOBS.get((q.get("id") or [""])[0])
            return self._send(200 if job else 404, job or {"error": "no such job"})
        if u.path == "/api/file":
            p = Path((q.get("path") or [""])[0]).resolve()
            if not any(p.is_relative_to(d.resolve()) for d in ALLOWED_DOWNLOAD_DIRS) or not p.is_file() \
                    or p.suffix.lower() not in (".md", ".xlsx", ".log"):
                return self._send(403, {"error": "not allowed"})
            ctype = {".md": "text/markdown; charset=utf-8", ".log": "text/plain; charset=utf-8"}.get(
                p.suffix.lower(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            data = p.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="{p.name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        if not self._same_origin():
            return self._send(403, {"error": "cross-site request refused"})
        if self._auth_routes_post(u.path):
            return
        if u.path.startswith("/api/") and "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._send(415, {"error": "send JSON (Content-Type: application/json)"})
        try:
            req = self._body()
        except ValueError as e:
            return self._send(413 if "too large" in str(e) else 400, {"error": str(e) if "too large" in str(e) else "invalid JSON"})
        if u.path == "/api/update/install":   # Install now: restart into the downloaded version when nothing runs
            from povpush import updates
            if updates.STATE["error"] and not updates.STATE["staged"]:
                return self._send(409, {"error": updates.STATE["error"]})
            updates.STATE["install_now"] = True           # not downloaded yet: download, check, then restart
            updates.WAKE.set()
            return self._send(200, {"ok": True, "version": updates.STATE["staged"], "downloading": not updates.STATE["staged"]})
        if u.path == "/api/plan":
            try:
                prod = PRODUCTS[req["product"]]
                cases = load_usecases(prod.packs_dir)
                order = resolve_order(req.get("usecases") or [], cases)
                tvars = {}
                if req.get("tenant") and req["tenant"] in read_tenants():
                    tvars = tenant_variables(read_tenants()[req["tenant"]], prod)
                overrides = tvars | (req.get("vars") or {})
                if PRODUCTS[req["product"]].backend == "pab" and (req.get("options") or {}).get("mode"):
                    overrides["pab_mode"] = req["options"]["mode"]
                try:
                    tsg = creds_for(req).get("tsg_id")
                except (SystemExit, KeyError, ValueError):
                    tsg = None
                variables = merged_variables(order, cases, overrides, tsg_id=tsg)
                plan = build_plan(order, cases, variables, allowed_kinds=set(prod.kinds))
                sel = selection(plan, req.get("exclude") or [])
                return self._send(200, {"order": order, "variables": variables, "tenant_variables": tvars,
                                        "items": [{"usecase": p.usecase, "kind": p.kind, "name": p.name, "section": p.section,
                                                   "body": p.body, "sel": sel[p.name]} for p in plan]})
            except (SystemExit, KeyError, ValueError) as e:
                return self._send(400, {"error": str(e)})
        if u.path == "/api/demo-xlsx":      # demo script tables -> Excel, to share with the customer
            from povpush.export import demo_workbook
            try:
                data = demo_workbook(str(req.get("title") or "POV demo script"), req.get("tables") or [])
            except Exception as e:  # noqa: BLE001
                return self._send(400, {"error": f"Could not build the Excel file: {e}"})
            fname = re.sub(r"[^A-Za-z0-9._-]+", "-", str(req.get("filename") or "pov-demo-script")) + ".xlsx"
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if u.path == "/api/demo-docx":      # demo script -> Word test-results document
            from povpush.export import demo_results_docx
            try:
                data = demo_results_docx(str(req.get("title") or "POV test results"), str(req.get("tenant") or ""),
                                         req.get("prereqs") or [], req.get("tables") or [])
            except Exception as e:  # noqa: BLE001
                return self._send(400, {"error": f"Could not build the Word file: {e}"})
            fname = re.sub(r"[^A-Za-z0-9._-]+", "-", str(req.get("filename") or "pov-test-results")) + ".docx"
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if u.path == "/api/pab-identity":
            try:
                return self._send(200, pab_identity(req))
            except (ValueError, SystemExit) as e:
                return self._send(400, {"error": str(e)})
        if u.path == "/api/dlp-profiles":
            try:
                return self._send(200, list_dlp_profiles(req))
            except (ValueError, SystemExit) as e:
                return self._send(400, {"error": str(e)})
        if u.path == "/api/folders":
            try:
                return self._send(200, list_folders(req))
            except (ValueError, SystemExit) as e:
                return self._send(400, {"error": str(e)})
            except AuthError as e:
                return self._send(400, {"error": f"Sign-in to the tenant failed: {e}"})
            except ApiError as e:
                return self._send(400, {"error": f"Could not read folders: {e}"})
            except Exception as e:  # noqa: BLE001 - network problems etc.
                return self._send(400, {"error": f"Could not reach Strata Cloud Manager: {e}"})
        if u.path == "/api/tenants/save":
            try:
                name = STATE.save_tenant(req)
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, {"ok": True, "name": name, "tenants": tenant_summary()})
        if u.path == "/api/tenants/delete":
            if RUN_LOCK.locked():
                return self._send(409, {"error": "A job is running - wait for it to finish, then delete the tenant."})
            try:
                wiped = wipe_tenant(str(req.get("name", "")))
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            return self._send(200, {"ok": True, "wiped": wiped, "tenants": tenant_summary()})
        if u.path == "/api/overrides":
            if req.get("product") not in PRODUCTS or not isinstance(req.get("vars"), dict):
                return self._send(400, {"error": "bad request"})
            STATE.set_overrides(req.get("tenant") or "", req["product"], req["vars"])
            return self._send(200, {"ok": True})
        if u.path == "/api/run":
            if req.get("command") not in ("test", "check", "preview", "apply", "cleanup", "push", "publish", "export", "inspect"):
                return self._send(400, {"error": "unknown command"})
            if req.get("product") not in PRODUCTS:
                return self._send(400, {"error": "unknown product"})
            if RUN_LOCK.locked():
                return self._send(409, {"error": "another job is running"})
            for old in list(JOBS)[:-49]:          # keep the last 50 job logs in memory (all are also on disk)
                if JOBS[old].get("status") != "running":
                    JOBS.pop(old, None)
            job_id = uuid.uuid4().hex[:12]
            JOBS[job_id] = {"id": job_id, "status": "running", "log": "", "exit_code": None, "file": None,
                            "command": req["command"], "product": req.get("product")}
            threading.Thread(target=run_job, args=(job_id, req), daemon=True).start()
            return self._send(200, {"job_id": job_id})
        return self._send(404, {"error": "not found"})


def main():
    ap = argparse.ArgumentParser(description="Prisma SASE POV Runner GUI")
    ap.add_argument("--host", default=os.environ.get("POV_GUI_HOST", "127.0.0.1"),
                    help="address to listen on (default 127.0.0.1; 0.0.0.0 inside a container)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("POV_GUI_PORT", "8765")))
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (WORK / "runs").mkdir(exist_ok=True)
    (WORK / "exports").mkdir(exist_ok=True)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    url = f"http://{'127.0.0.1' if a.host in ('0.0.0.0', '::') else a.host}:{a.port}"
    print(f"Prisma SASE POV Runner GUI listening on {a.host}:{a.port} - open {url}  (Ctrl+C to stop)", flush=True)
    global REQUIRE_AUTH
    REQUIRE_AUTH = a.host not in ("127.0.0.1", "localhost", "::1")
    if REQUIRE_AUTH or AUTH.configured():
        state = (f"account '{AUTH.username()}'" if AUTH.configured()
                 else "no account yet - open the URL to create one")
        print(f"Sign-in required ({state}). Account file: {DATA_DIR / 'auth.json'}", flush=True)
    if not a.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    from povpush import updates
    updates.account_tz = AUTH.timezone      # the time zone chosen at registration decides when 03:00 is
    if updates.auto_enabled():      # automatic updates: download, check, restart into the new version at night

        def _restart():
            print("Automatic update: restarting into the new version", flush=True)
            threading.Timer(1.0, lambda: os._exit(0)).start()     # the container restarts; launcher.py picks it up

        busy = lambda: any(j.get("status") == "running" for j in JOBS.values())   # noqa: E731
        threading.Thread(target=updates.auto_loop, daemon=True, name="auto-update",
                         args=(__version__, Path(os.environ.get("POV_IMAGE_ROOT") or ROOT), DATA_DIR, busy,
                               _restart)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
