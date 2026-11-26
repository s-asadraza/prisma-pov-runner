#!/usr/bin/env python3
"""Local web GUI for the Prisma Access / Prisma Browser POV tools.

    python gui.py            -> opens http://127.0.0.1:8765
    python gui.py --port 9000 --no-browser
    python gui.py --host 0.0.0.0 --no-browser      (containers; set POV_GUI_PASSWORD)

Binds to localhost unless --host / POV_GUI_HOST says otherwise. If POV_GUI_PASSWORD is set, the
browser asks for it (HTTP basic auth, any user name). Uses the same packs, tenants file and engine
as the CLIs.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hmac
import io
import json
import os
import re
import sys
import threading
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
from povpush.cli import DEFAULT_CONFIG, PRODUCTS, main as cli_main, tenant_variables  # noqa: E402
from povpush.engine import build_plan, load_usecases, merged_variables, resolve_order  # noqa: E402

INDEX = ROOT / "gui" / "index.html"
ALLOWED_DOWNLOAD_DIRS = [ROOT / "runs", ROOT / "exports"]

GUI_PASSWORD = os.environ.get("POV_GUI_PASSWORD", "")
JOBS: dict[str, dict] = {}
RUN_LOCK = threading.Lock()


# --------------------------------------------------------------------------- helpers
def read_tenants() -> dict:
    if not DEFAULT_CONFIG.exists():
        return {}
    return (yaml.safe_load(DEFAULT_CONFIG.read_text()) or {}).get("tenants", {}) or {}


def tenant_summary() -> list[dict]:
    out = []
    for name, t in read_tenants().items():
        secret_ok = bool(t.get("client_secret") or os.environ.get(t.get("client_secret_env") or "", ""))
        out.append({"name": name, "tsg_id": str(t.get("tsg_id", "")), "folder": t.get("folder", "Mobile Users"),
                    "push_folders": t.get("push_folders") or [], "secret_available": secret_ok,
                    "secret_env": t.get("client_secret_env", "")})
    return out


def packs_meta(product_key: str) -> list[dict]:
    prod = PRODUCTS[product_key]
    out = []
    for k, uc in load_usecases(prod.packs_dir).items():
        out.append({
            "key": k, "title": uc.title, "description": uc.description, "depends_on": uc.depends_on,
            "prerequisites": uc.prerequisites, "variables": uc.variables, "demo": uc.demo,
            "items": [{"kind": o["kind"], "name": o["body"].get("name"), "when": o.get("when")}
                      for o in uc.objects],
        })
    return out


class Tee(io.TextIOBase):
    def __init__(self, job):
        self.job = job

    def write(self, s):
        self.job["log"] += s
        return len(s)


def build_argv(req: dict) -> list[str]:
    cmd = req["command"]
    product = req["product"]
    opts = req.get("options") or {}
    argv: list[str] = []
    if cmd == "check":
        argv = ["plan", "--check"]
    else:
        argv = [cmd]
    if req.get("tenant"):
        argv += ["-t", req["tenant"]]
    if cmd in ("check", "apply", "cleanup", "export"):
        argv += ["-u", ",".join(req.get("usecases") or [])]
        for k, v in (req.get("vars") or {}).items():
            argv += ["--var", f"{k}={json.dumps(v)}"]
        if product == "browser" and opts.get("mode"):
            argv += ["--mode", opts["mode"]]
    if product == "access" and opts.get("folder") and cmd != "test":
        argv += ["--folder", opts["folder"]]
    if cmd in ("apply", "cleanup", "push", "publish"):
        argv.append("-y")
    if cmd == "apply":
        if opts.get("update"):
            argv.append("--update")
        if product == "access" and opts.get("push"):
            argv.append("--push")
        if product == "browser" and opts.get("no_publish"):
            argv.append("--no-publish")
        argv += ["--report-dir", str(ROOT / "runs")]
    if cmd == "cleanup":
        if product == "access" and opts.get("push"):
            argv.append("--push")
        if product == "browser" and opts.get("no_publish"):
            argv.append("--no-publish")
    if cmd == "export":
        name = f"{req.get('tenant') or 'pov'}-{product}-policy.xlsx"
        argv += ["--file", str(ROOT / "exports" / name)]
    return argv


def run_job(job_id: str, req: dict):
    job = JOBS[job_id]
    creds = req.get("creds") or {}
    env_keys = {"SCM_TSG_ID": creds.get("tsg_id"), "SCM_CLIENT_ID": creds.get("client_id"),
                "SCM_CLIENT_SECRET": creds.get("client_secret")}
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
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


# --------------------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "POVToolkit/" + __version__

    def log_message(self, fmt, *args):  # quieter console
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else (json.dumps(body) if ctype == "application/json"
                                                    else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self) -> bool:
        if not GUI_PASSWORD:
            return True
        hdr = self.headers.get("Authorization", "")
        if hdr.startswith("Basic "):
            try:
                _, _, pw = base64.b64decode(hdr[6:]).decode().partition(":")
            except ValueError:
                return False
            return hmac.compare_digest(pw, GUI_PASSWORD)
        return False

    def _deny(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="POV Toolkit"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        if not self._authorized():
            return self._deny()
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            return self._send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
        if u.path == "/api/meta":
            return self._send(200, {
                "version": __version__,
                "tenants_file": str(DEFAULT_CONFIG), "tenants": tenant_summary(),
                "products": {k: {"name": p.name, "packs": packs_meta(k)} for k, p in PRODUCTS.items()},
            })
        if u.path == "/api/job":
            job = JOBS.get((q.get("id") or [""])[0])
            return self._send(200 if job else 404, job or {"error": "no such job"})
        if u.path == "/api/file":
            p = Path((q.get("path") or [""])[0]).resolve()
            if not any(str(p).startswith(str(d.resolve())) for d in ALLOWED_DOWNLOAD_DIRS) or not p.is_file():
                return self._send(403, {"error": "not allowed"})
            ctype = ("text/markdown; charset=utf-8" if p.suffix == ".md" else
                     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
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
        if not self._authorized():
            return self._deny()
        u = urlparse(self.path)
        try:
            req = self._body()
        except ValueError:
            return self._send(400, {"error": "invalid JSON"})
        if u.path == "/api/plan":
            try:
                prod = PRODUCTS[req["product"]]
                cases = load_usecases(prod.packs_dir)
                order = resolve_order(req.get("usecases") or [], cases)
                tvars = {}
                if req.get("tenant") and req["tenant"] in read_tenants():
                    tvars = tenant_variables(read_tenants()[req["tenant"]], prod)
                overrides = tvars | (req.get("vars") or {})
                if req["product"] == "browser" and (req.get("options") or {}).get("mode"):
                    overrides["pab_mode"] = req["options"]["mode"]
                variables = merged_variables(order, cases, overrides)
                plan = build_plan(order, cases, variables, allowed_kinds=set(prod.kinds))
                return self._send(200, {"order": order, "variables": variables, "tenant_variables": tvars,
                                        "items": [{"usecase": p.usecase, "kind": p.kind, "name": p.name,
                                                   "body": p.body} for p in plan]})
            except (SystemExit, KeyError, ValueError) as e:
                return self._send(400, {"error": str(e)})
        if u.path == "/api/run":
            if req.get("command") not in ("test", "check", "apply", "cleanup", "push", "publish", "export"):
                return self._send(400, {"error": "unknown command"})
            if RUN_LOCK.locked():
                return self._send(409, {"error": "another job is running"})
            job_id = uuid.uuid4().hex[:12]
            JOBS[job_id] = {"id": job_id, "status": "running", "log": "", "exit_code": None, "file": None,
                            "command": req["command"], "product": req.get("product")}
            threading.Thread(target=run_job, args=(job_id, req), daemon=True).start()
            return self._send(200, {"job_id": job_id})
        return self._send(404, {"error": "not found"})


def main():
    ap = argparse.ArgumentParser(description="POV toolkit GUI")
    ap.add_argument("--host", default=os.environ.get("POV_GUI_HOST", "127.0.0.1"),
                    help="address to listen on (default 127.0.0.1; 0.0.0.0 inside a container)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("POV_GUI_PORT", "8765")))
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    (ROOT / "runs").mkdir(exist_ok=True)
    (ROOT / "exports").mkdir(exist_ok=True)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    url = f"http://{'127.0.0.1' if a.host in ('0.0.0.0', '::') else a.host}:{a.port}"
    print(f"POV Toolkit GUI listening on {a.host}:{a.port} - open {url}  (Ctrl+C to stop)", flush=True)
    if a.host not in ("127.0.0.1", "localhost", "::1") and not GUI_PASSWORD:
        print("WARNING: listening on a non-local address without POV_GUI_PASSWORD. Anyone who can reach "
              "this port can push policy with the tenants' credentials. Publish the port on 127.0.0.1 "
              "only, or set POV_GUI_PASSWORD.", flush=True)
    if not a.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
