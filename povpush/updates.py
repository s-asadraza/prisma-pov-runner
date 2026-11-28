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

import requests

DEFAULT_REPO = "s-asadraza/prisma-pov-toolkit"      # GitHub redirects this name if the repository is renamed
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


def parse_changelog(text: str) -> list[dict]:
    """'## 2.21.0 (2026-11-29)' headings with '- ' bullets -> [{version, date, changes: [...]}], newest first."""
    out: list[dict] = []
    for line in text.splitlines():
        m = re.match(r"^##\s+v?(\d+\.\d+\.\d+)\s*(?:\(([^)]*)\))?", line)
        if m:
            out.append({"version": m.group(1), "date": m.group(2) or "", "changes": []})
        elif out and line.strip().startswith("- "):
            out[-1]["changes"].append(line.strip()[2:].strip())
    return out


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
        if not force and _cache["data"] and time.time() - _cache["at"] < CACHE_SECONDS:
            return _cache["data"] | {"current": current}
    repo = os.environ.get("POV_UPDATE_REPO", DEFAULT_REPO)
    token = os.environ.get("POV_UPDATE_TOKEN", "")
    data: dict = {"current": current, "repo": repo, "how_to": HOW_TO,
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
    except requests.RequestException as e:
        data["error"] = f"Could not reach GitHub ({type(e).__name__})."
    with _lock:
        _cache.update(at=time.time(), data=data)
    return data
