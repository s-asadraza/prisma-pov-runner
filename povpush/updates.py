"""Check GitHub for a newer POV Runner version and read what changed from CHANGELOG.md.

The repository is set with POV_UPDATE_REPO (owner/name). A private repository needs POV_UPDATE_TOKEN: a GitHub
fine-grained token with read-only "Contents" access to that one repository. POV_UPDATE_CHECK=0 turns the check off.
Results are cached for an hour so the GUI never waits on GitHub more than once in that time.
"""

from __future__ import annotations

import os
import re
import threading
import time

from pathlib import Path

import requests

DEFAULT_REPO = "s-asadraza/prisma-pov-runner"       # renamed from prisma-pov-toolkit (GitHub redirects the old name)
CACHE_SECONDS = 3600
_lock = threading.Lock()
_cache: dict = {"at": 0.0, "data": None}

HOW_TO = {
    "image": ["Open a terminal in the folder with docker-compose.yml on the server",
              "Download the new image: `docker compose pull`",
              "Restart with it: `docker compose up -d`",
              "Reload the GUI page (Ctrl+F5). Tenants, saved values, reports and the sign-in account are kept"],
    "source": ["Open a terminal in the POV Runner folder on the server (the git checkout)",
               "Get the new code: `git pull`",
               "Rebuild and restart: `docker compose up -d --build`",
               "Reload the GUI page (Ctrl+F5). Tenants, saved values, reports and the sign-in account are kept"],
}


def _vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


LABELS = ("New feature", "Improvement", "Bug fix")


def parse_changelog(text: str) -> list[dict]:
    """'## 2.21.0 (2026-11-29)' headings with '- ' bullets -> [{version, date, changes: [...], items: [...]}],
    newest first. A bullet may start with a label: '- **New feature:** ...', '- **Improvement:** ...',
    '- **Bug fix:** ...'; items carry {label, text} ('' when the bullet has no label)."""
    out: list[dict] = []
    for line in text.splitlines():
        m = re.match(r"^##\s+v?(\d+\.\d+\.\d+)\s*(?:\(([^)]*)\))?", line)
        if m:
            out.append({"version": m.group(1), "date": m.group(2) or "", "changes": [], "items": []})
        elif out and line.strip().startswith("- "):
            body = line.strip()[2:].strip()
            lm = re.match(r"^\*\*(New feature|Improvement|Bug fix):?\*\*:?\s*", body, re.I)
            label = next((x for x in LABELS if lm and x.lower() == lm.group(1).lower()), "")
            text = body[lm.end():] if lm else body
            out[-1]["changes"].append(text)
            out[-1]["items"].append({"label": label, "text": text})
    return out


def local_changes(current: str, since: str, path) -> list[dict]:
    """Versions after `since` up to and including `current`, read from the CHANGELOG.md shipped with this version
    (for the "What's new" pop-up after an update)."""
    try:
        versions = parse_changelog(open(path, encoding="utf-8").read())
    except OSError:
        return []
    return [v for v in versions if _vtuple(since) < _vtuple(v["version"]) <= _vtuple(current)][:30]


# ----------------------------------------------------------------------------------------- automatic updates
# The app updates itself, inside its own container: a newer version is downloaded from GitHub into the data volume
# (POV_DATA/app/v<version>), checked (same Python requirements, every file compiles, the packs render), and the app
# restarts into it at 03:00 local time (POV_UPDATE_HOUR) when no push or cleanup is running - or at once when someone
# clicks Install now, or right after the container starts (a server that was off for months catches up before anyone
# starts working). Local time is the time zone chosen when the account was created (Account page to change it); without
# one, the browser's time zone. POV_UPDATE_TZ overrides both. launcher.py starts the newest installed version and falls back to the image's own
# version if an update fails to start. POV_AUTO_UPDATE=off turns this off (the GUI then only shows what is new).
STATE: dict = {"staged": "", "error": "", "install_now": False}
CLIENT_TZ: dict = {"name": "", "offset": None}      # the browser's time zone: IANA name + minutes east of UTC
TZ_FILE: Path | None = None
account_tz = lambda: ""                             # noqa: E731 - set by gui.py: the time zone chosen at registration
WAKE = threading.Event()                            # wakes the updater: an update was found, or Install now
STARTUP_WINDOW = 900                                # seconds after start in which a found update installs at once


def auto_enabled() -> bool:
    return os.environ.get("POV_AUTO_UPDATE", "on").lower() not in ("off", "0", "false", "no") \
        and os.environ.get("POV_UPDATE_CHECK", "1") != "0" and _in_container()


def _in_container() -> bool:
    return os.path.exists("/.dockerenv") or bool(os.environ.get("POV_IMAGE_ROOT"))


def update_hour() -> int:
    try:
        return max(0, min(23, int(os.environ.get("POV_UPDATE_HOUR", "3"))))
    except ValueError:
        return 3


def set_client_tz(name: str, offset) -> None:
    """Remember the time zone a browser reported (kept in the data volume, so it survives restarts)."""
    import json
    name = name if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_+\-/]{1,64}", name or "") else ""
    try:
        offset = max(-840, min(840, int(offset)))
    except (TypeError, ValueError):
        offset = None
    if not name and offset is None or (CLIENT_TZ["name"], CLIENT_TZ["offset"]) == (name, offset):
        return
    CLIENT_TZ.update(name=name, offset=offset)
    if TZ_FILE:
        try:
            TZ_FILE.parent.mkdir(parents=True, exist_ok=True)
            TZ_FILE.write_text(json.dumps(CLIENT_TZ))
        except OSError:
            pass


def _load_client_tz() -> None:
    import json
    try:
        d = json.loads(TZ_FILE.read_text()) if TZ_FILE else {}
        set_client_tz(d.get("name") or "", d.get("offset"))
    except (OSError, ValueError, AttributeError):
        pass


def local_now():
    """(now in the local time zone, its label).
    Order: POV_UPDATE_TZ, the account's time zone (chosen at registration), TZ, the browser's zone, UTC."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    try:
        acc = account_tz() or ""
    except Exception:  # noqa: BLE001
        acc = ""
    for name in (os.environ.get("POV_UPDATE_TZ"), acc, os.environ.get("TZ"), CLIENT_TZ["name"]):
        if name in ("UTC", "Etc/UTC") and name == acc:
            return now, "UTC"                       # UTC chosen on purpose
        if name and name not in ("UTC", "Etc/UTC"):
            try:
                from zoneinfo import ZoneInfo
                return now.astimezone(ZoneInfo(name)), name
            except Exception:  # noqa: BLE001 - unknown zone or no tz database: try the next source
                continue
    if CLIENT_TZ["offset"] not in (None, 0):
        off = CLIENT_TZ["offset"]
        return now.astimezone(timezone(timedelta(minutes=off))), \
            f"UTC{'+' if off > 0 else '-'}{abs(off) // 60:02d}:{abs(off) % 60:02d}"
    return now, "UTC"


def auto_update() -> dict:
    """What the GUI says about automatic updates."""
    on = auto_enabled()
    label = local_now()[1]
    when = f"tonight at {update_hour():02d}:00 {'UTC' if label == 'UTC' else 'local time (' + label + ')'}"
    return {"auto": on, "when": when if on else "", "staged": STATE["staged"], "stage_error": STATE["error"]}


def _failed_before(version: str, apps: Path) -> bool:
    import json
    try:
        return f"v{version}" in json.loads((apps / "bad.json").read_text())
    except (OSError, ValueError):
        return False


def stage(latest: str, repo: str, token: str, apps: Path, req_now: str) -> str:
    """Download `latest` from GitHub into apps/v<latest>, check it, return '' or why it cannot be installed."""
    import io
    import shutil
    import subprocess
    import sys
    import tarfile
    dest = apps / f"v{latest}"
    if (dest / "gui.py").is_file():
        return ""
    apps.mkdir(parents=True, exist_ok=True)
    hdrs = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "prisma-sase-pov-runner"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    r = requests.get(f"https://api.github.com/repos/{repo}/tarball/main", headers=hdrs, timeout=60)
    if r.status_code != 200:
        return f"GitHub refused the download (HTTP {r.status_code})."
    tmp = apps / f".tmp-{latest}"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir()
    try:
        with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:gz") as tf:
            tf.extractall(tmp, filter="data")
        tops = [d for d in tmp.iterdir() if d.is_dir()]
        if len(tops) != 1:
            return "The download did not look like the POV Runner."
        src = tops[0]
        m = re.search(r'__version__\s*=\s*"([^"]+)"', (src / "povpush" / "__init__.py").read_text())
        if not m or _vtuple(m.group(1)) != _vtuple(latest):
            return "The downloaded version does not match the changelog yet - trying again later."
        if (src / "requirements.txt").read_text() != req_now:
            return "This version needs other Python packages, so it comes as a new image: run " \
                   "'docker compose pull && docker compose up -d' on the server."
        for f in src.rglob("*.py"):
            if "tests" not in f.parts:
                compile(f.read_text(encoding="utf-8"), str(f), "exec")
        chk = subprocess.run([sys.executable, "prisma_browser.py", "plan", "-u", "all"], cwd=src,
                             env=dict(os.environ, POV_UPDATE_CHECK="0"), capture_output=True, text=True, timeout=120)
        if chk.returncode != 0:
            return "The new version did not pass its self-check; staying on this version."
        shutil.rmtree(src / "tests", ignore_errors=True)
        src.rename(dest)
        for old in sorted(apps.glob("v*"), key=lambda d: _vtuple(d.name))[:-2]:   # keep the two newest
            shutil.rmtree(old, ignore_errors=True)
        return ""
    except Exception as e:  # noqa: BLE001 - any problem means: do not install, tell the GUI
        return f"Could not prepare the update ({type(e).__name__})."
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def auto_loop(current: str, image_root: Path, data_dir: Path, busy, restart) -> None:
    """Background thread: check hourly; download + check a newer version; restart into it at 03:00 local time, right
    after the container started, or when Install now was clicked - always only while nothing is running."""
    global TZ_FILE
    TZ_FILE = data_dir / "client-tz.json"
    _load_client_tz()
    req_now = (image_root / "requirements.txt").read_text() if (image_root / "requirements.txt").is_file() else ""
    started = time.time()
    while True:
        try:
            if auto_enabled():
                info = check(current)
                latest = info.get("latest") or ""
                if info.get("newer") and STATE["staged"] != latest:
                    if _failed_before(latest, data_dir / "app"):
                        err = f"v{latest} did not start on this server, so it stays on v{current}. Update the image: " \
                              "run 'docker compose pull && docker compose up -d'."
                    else:
                        err = stage(latest, info.get("repo") or DEFAULT_REPO, os.environ.get("POV_UPDATE_TOKEN", ""),
                                    data_dir / "app", req_now)
                    STATE.update(staged="" if err else latest, error=err)
                if STATE["staged"] and not busy() and (
                        STATE["install_now"] or time.time() - started < STARTUP_WINDOW
                        or local_now()[0].hour == update_hour()):
                    restart()
                    return
        except Exception:  # noqa: BLE001 - the updater must never take the GUI down
            pass
        failed = bool((_cache["data"] or {}).get("error"))
        WAKE.wait(60 if STATE["staged"] else 300 if failed else 3600)   # staged: look every minute for a quiet moment
        WAKE.clear()


def _get(path: str, repo: str, token: str) -> requests.Response:
    hdrs = {"Accept": "application/vnd.github.raw+json", "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "prisma-sase-pov-runner"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    return requests.get(f"https://api.github.com/repos/{repo}/contents/{path}", params={"ref": "main"},
                        headers=hdrs, timeout=8)


def check(current: str, force: bool = False) -> dict:
    """{current, latest, newer, changes: [...versions newer than current], how_to, error, checked_at}."""
    if os.environ.get("POV_UPDATE_CHECK", "1") == "0":
        return {"current": current, "disabled": True}
    with _lock:
        ttl = 300 if (_cache["data"] or {}).get("error") else CACHE_SECONDS   # retry failures after 5 minutes
        if not force and _cache["data"] and time.time() - _cache["at"] < ttl:
            return _cache["data"] | {"current": current}
    repo = os.environ.get("POV_UPDATE_REPO", DEFAULT_REPO)
    token = os.environ.get("POV_UPDATE_TOKEN", "")
    data: dict = {"current": current, "repo": repo, "how_to": HOW_TO, **auto_update(),
                  "checked_at": time.strftime("%Y-%m-%d %H:%M")}
    try:
        r = _get("CHANGELOG.md", repo, token)
        if r.status_code in (401, 403, 404):
            data["error"] = ("The repository is private or not reachable. Set POV_UPDATE_TOKEN (a read-only GitHub "
                             "token for it) on the server to check for updates." if not token else
                             f"GitHub refused the token for {repo} (HTTP {r.status_code}).")
        elif r.status_code != 200:
            data["error"] = f"GitHub answered HTTP {r.status_code}."
        else:
            versions = parse_changelog(r.text)
            latest = versions[0]["version"] if versions else current
            data.update(latest=latest, newer=_vtuple(latest) > _vtuple(current),
                        changes=[v for v in versions if _vtuple(v["version"]) > _vtuple(current)][:30])
            if data["newer"] and STATE["staged"] != latest:
                WAKE.set()                                  # a check from the GUI found it: download it now
    except requests.RequestException as e:
        data["error"] = f"Could not reach GitHub ({type(e).__name__})."
    with _lock:
        _cache.update(at=time.time(), data=data)
    return data
