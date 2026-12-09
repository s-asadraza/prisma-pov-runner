"""Start the POV Runner GUI - the newest installed version.

The container image carries one version of the code. Automatic updates (povpush/updates.py) download newer versions
from GitHub into the data volume (POV_DATA/app/<version>/) and restart; this launcher then runs the newest version that
is newer than the image, has the same Python requirements, and has not failed before. If that version exits with an
error within a minute of starting, it is marked bad and the image's own version starts instead - an update can never
leave the app down.

    python launcher.py --no-browser        (the container's default command)
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

IMAGE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("POV_DATA") or IMAGE / "data")
APPS = DATA / "app"
BAD = APPS / "bad.json"


def version_of(root: Path) -> tuple:
    try:
        m = re.search(r'__version__\s*=\s*"([^"]+)"', (root / "povpush" / "__init__.py").read_text())
        return tuple(int(x) for x in re.findall(r"\d+", m.group(1))[:3]) if m else (0,)
    except OSError:
        return (0,)


def _bad() -> list[str]:
    try:
        return json.loads(BAD.read_text())
    except (OSError, ValueError):
        return []


def pick() -> Path:
    """The newest usable installed version, or the image's own code."""
    best, best_v = IMAGE, version_of(IMAGE)
    req = (IMAGE / "requirements.txt").read_text() if (IMAGE / "requirements.txt").is_file() else ""
    bad = _bad()
    for d in sorted(APPS.glob("v*")) if APPS.is_dir() else []:
        v = version_of(d)
        if d.name in bad or v <= best_v or not (d / "gui.py").is_file():
            continue
        if (d / "requirements.txt").is_file() and (d / "requirements.txt").read_text() != req:
            continue                    # needs other Python packages: only a new image can bring those
        best, best_v = d, v
    return best


def main() -> int:
    root = pick()
    env = dict(os.environ, POV_WORK=str(IMAGE), POV_IMAGE_ROOT=str(IMAGE))
    print(f"POV Runner: starting {'installed update ' + root.name if root != IMAGE else 'the image version'}",
          flush=True)
    started = time.time()
    proc = subprocess.Popen([sys.executable, str(root / "gui.py"), *sys.argv[1:]], cwd=str(root), env=env)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda s, _f: proc.send_signal(s))
    rc = proc.wait()
    if rc not in (0, -signal.SIGTERM, -signal.SIGINT) and root != IMAGE and time.time() - started < 60:
        # the update does not start: never try it again, start the image's version
        try:
            BAD.write_text(json.dumps(sorted(set(_bad() + [root.name]))))
        except OSError:
            pass
        print(f"POV Runner: update {root.name} failed to start (exit {rc}); using the image version", flush=True)
        os.execv(sys.executable, [sys.executable, __file__, *sys.argv[1:]])
    return 0 if rc in (0, -signal.SIGTERM, -signal.SIGINT) else rc


if __name__ == "__main__":
    sys.exit(main())
