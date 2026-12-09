"""Sign-in for the web GUI: one local account, salted PBKDF2 hash, cookie sessions, rate limiting.

The account lives in <data dir>/auth.json (created from the first-run setup page, so the password
never has to be put in a file or environment variable by hand). For headless setups,
POV_GUI_USER + POV_GUI_PASSWORD can be given instead.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

SESSION_COOKIE = "pov_session"
SESSION_TTL = int(os.environ.get("POV_SESSION_HOURS", "12")) * 3600
PBKDF2_ITERATIONS = 600_000
MIN_PASSWORD = 10
MAX_FAILS_PER_MIN = 5


class AuthStore:
    def __init__(self, data_dir: Path):
        self.path = data_dir / "auth.json"
        self.env_user = os.environ.get("POV_GUI_USER", "")
        self.env_password = os.environ.get("POV_GUI_PASSWORD", "")
        self._lock = threading.Lock()

    # ---- account
    def _load(self) -> dict | None:
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return None

    def configured(self) -> bool:
        return self._load() is not None or bool(self.env_user and self.env_password)

    def username(self) -> str:
        acc = self._load()
        return acc["user"] if acc else self.env_user

    @staticmethod
    def _hash(password: str, salt: bytes, iterations: int) -> str:
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations).hex()

    def verify(self, user: str, password: str) -> bool:
        acc = self._load()
        if acc:
            calc = self._hash(password, bytes.fromhex(acc["salt"]), int(acc["iterations"]))
            ok_pw = hmac.compare_digest(calc, acc["hash"])
            return hmac.compare_digest(user.strip().lower(), acc["user"].lower()) and ok_pw
        if self.env_user and self.env_password:
            return (hmac.compare_digest(user.strip().lower(), self.env_user.lower())
                    and hmac.compare_digest(password, self.env_password))
        return False

    def timezone(self) -> str:
        """The account's time zone (IANA name, e.g. Asia/Qatar), or '' if none was chosen."""
        acc = self._load()
        return (acc or {}).get("tz", "")

    def set(self, user: str, password: str, tz: str | None = None) -> None:
        salt = secrets.token_bytes(16)
        rec = {"user": user.strip(), "salt": salt.hex(), "iterations": PBKDF2_ITERATIONS,
               "hash": self._hash(password, salt, PBKDF2_ITERATIONS),
               "tz": tz if tz is not None else self.timezone(),
               "updated": time.strftime("%Y-%m-%d %H:%M:%S")}
        self._write(rec)

    def set_timezone(self, tz: str) -> None:
        acc = self._load()
        if acc:
            acc["tz"] = tz
            self._write(acc)

    def _write(self, rec: dict) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(rec, indent=2))
            os.chmod(tmp, 0o600)
            tmp.replace(self.path)


class Sessions:
    """Sign-in sessions. With a path they survive restarts (only SHA-256 hashes of tokens are stored)."""

    def __init__(self, path: Path | None = None):
        self._s: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()
        self.path = path
        if path:
            try:
                raw = json.loads(path.read_text())
                now = time.time()
                self._s = {k: (v[0], float(v[1])) for k, v in raw.items() if float(v[1]) > now}
            except (OSError, ValueError, TypeError, IndexError):
                self._s = {}

    @staticmethod
    def _h(tok: str) -> str:
        return hashlib.sha256(tok.encode()).hexdigest()

    def _save(self) -> None:
        if not self.path:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({k: [u, e] for k, (u, e) in self._s.items()}))
            os.chmod(tmp, 0o600)
            tmp.replace(self.path)
        except OSError:
            pass

    def create(self, user: str) -> str:
        tok = secrets.token_urlsafe(32)
        with self._lock:
            now = time.time()
            self._s = {k: v for k, v in self._s.items() if v[1] > now}
            self._s[self._h(tok)] = (user, now + SESSION_TTL)
            self._save()
        return tok

    def get(self, tok: str | None) -> str | None:
        if not tok:
            return None
        with self._lock:
            k = self._h(tok)
            v = self._s.get(k)
            if not v:
                return None
            if v[1] < time.time():
                self._s.pop(k, None)
                self._save()
                return None
            return v[0]

    def drop(self, tok: str | None) -> None:
        with self._lock:
            if self._s.pop(self._h(tok or ""), None):
                self._save()

    def drop_all(self) -> None:
        with self._lock:
            self._s.clear()
            self._save()


class RateLimiter:
    def __init__(self, limit: int = MAX_FAILS_PER_MIN, window: int = 60):
        self.limit, self.window = limit, window
        self._f: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def blocked(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            d = self._f[ip]
            while d and d[0] < now - self.window:
                d.popleft()
            return len(d) >= self.limit

    def fail(self, ip: str) -> None:
        with self._lock:
            self._f[ip].append(time.time())

    def reset(self, ip: str) -> None:
        with self._lock:
            self._f.pop(ip, None)


def cookie_value(header: str | None, name: str = SESSION_COOKIE) -> str | None:
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return None


def session_cookie(token: str, secure: bool, max_age: int = SESSION_TTL) -> str:
    c = f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    return c + ("; Secure" if secure else "")


# --------------------------------------------------------------------------- pages
_CSS = """
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f5f7;
font:14px/1.45 -apple-system,"Segoe UI",Roboto,Arial,sans-serif;color:#1d2433}
.card{width:min(380px,92vw);background:#fff;border:1px solid #e3e6ec;border-radius:12px;padding:28px 28px 24px;
box-shadow:0 8px 30px rgba(20,26,38,.06)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:20px}
.logo{width:34px;height:34px;display:block}
.tag{color:#667085;margin:4px 0 18px}
label{display:block;font-size:12px;color:#667085;margin:12px 0 4px}
input,select{width:100%;background:#fff;color:inherit;padding:10px 11px;border:1px solid #d6dae1;border-radius:8px;font:inherit}
input:focus,select:focus{outline:2px solid #fa582d33;border-color:#fa582d}
button{width:100%;margin-top:18px;padding:10px;border:0;border-radius:8px;background:#fa582d;color:#fff;
font-weight:700;font-size:14px;cursor:pointer}
.msg{padding:9px 11px;border-radius:8px;font-size:13px;margin-bottom:6px}
.err{background:#fbe6e4;color:#c0362c}.info{background:#eef0f4;color:#475069}.ok{background:#e3f4ea;color:#1f8a4c}
.hint{font-size:12px;color:#8a93a6;margin-top:4px}.sep{border:0;border-top:1px solid #e3e6ec;margin:22px 0 6px}
.foot{margin-top:14px;font-size:12px;color:#8a93a6;text-align:center}.foot a{color:#667085}
"""

MESSAGES = {
    "1": ("info", "Your session has ended. Please sign in again."),
    "2": ("err", "Incorrect username or password."),
    "3": ("err", "Too many attempts. Wait a minute and try again."),
    "4": ("ok", "Account created. Sign in with your new credentials."),
    "5": ("ok", "Password changed. Sign in again."),
    "6": ("info", "You have signed out."),
    "7": ("ok", "Time zone saved."),
}


# ---- time zone (used for the 03:00 automatic update)
def timezones() -> list[str]:
    try:
        from zoneinfo import available_timezones
        zones = sorted(z for z in available_timezones() if "/" in z and not z.startswith(("Etc/", "SystemV/", "US/"))
                       and z.split("/")[0] in ("Africa", "America", "Antarctica", "Asia", "Atlantic", "Australia",
                                               "Europe", "Indian", "Pacific"))
    except Exception:  # noqa: BLE001 - no time-zone database: offer the common ones
        zones = []
    return ["UTC"] + (zones or ["Asia/Dubai", "Asia/Karachi", "Asia/Qatar", "Asia/Riyadh", "Asia/Singapore",
                                "Australia/Sydney", "Europe/London", "Europe/Berlin", "America/New_York",
                                "America/Los_Angeles"])


def valid_timezone(tz: str) -> bool:
    if tz == "UTC":
        return True
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(tz)
        return tz in timezones()
    except Exception:  # noqa: BLE001
        return False


def _tz_field(current: str = "") -> str:
    opts = "".join(f"<option{' selected' if z == current else ''}>{html.escape(z)}</option>" for z in timezones())
    # no saved zone yet: pre-select the browser's own
    js = "" if current else ("<script>try{const z=Intl.DateTimeFormat().resolvedOptions().timeZone,"
                             "s=document.getElementById('tz');if([...s.options].some(o=>o.value===z))s.value=z}"
                             "catch(e){}</script>")
    return (f"<label for='tz'>Time zone</label><select id='tz' name='tz' required>{opts}</select>{js}"
            "<div class='hint'>Automatic updates install at 03:00 in this time zone.</div>")


def _page(title: str, body: str) -> bytes:
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='robots' content='noindex'>"
            f"<meta name='viewport' content='width=device-width, initial-scale=1'><link rel='icon' type='image/svg+xml' href='/logo.svg'>"
            f"<title>{html.escape(title)}</title><style>{_CSS}</style></head><body><div class='card'>"
            f"<div class='brand'><img class='logo' src='/logo.svg' alt=''>Prisma SASE POV Runner</div>{body}<p class='muted' style='margin-top:18px;font-size:12px'>Support &amp; feedback: <a href='mailto:asraza@paloaltonetworks.com'>asraza@paloaltonetworks.com</a></p></div></body></html>").encode()


def _msg(code: str | None, extra: str = "") -> str:
    out = ""
    if code in MESSAGES:
        cls, text = MESSAGES[code]
        out += f"<div class='msg {cls}'>{html.escape(text)}</div>"
    if extra:
        out += f"<div class='msg err'>{html.escape(extra)}</div>"
    return out


def login_page(code: str | None = None) -> bytes:
    return _page("Prisma SASE POV Runner · Sign in", f"""
<div class='tag'>Sign in to push Prisma Access &amp; Prisma Browser POV policy.</div>{_msg(code)}
<form method='post' action='/login' autocomplete='on'>
<label for='u'>Username</label><input id='u' name='username' autocomplete='username' required autofocus>
<label for='p'>Password</label><input id='p' name='password' type='password' autocomplete='current-password' required>
<button type='submit'>Sign in</button></form>""")


def setup_page(error: str = "") -> bytes:
    return _page("Prisma SASE POV Runner · Create account", f"""
<div class='tag'>First run: create the account that signs in to the POV Runner.</div>{_msg(None, error)}
<form method='post' action='/setup' autocomplete='off'>
<label for='u'>Username</label><input id='u' name='username' autocomplete='username' required autofocus>
<label for='p'>Password (at least {MIN_PASSWORD} characters)</label>
<input id='p' name='password' type='password' autocomplete='new-password' required minlength='{MIN_PASSWORD}'>
<label for='c'>Confirm password</label>
<input id='c' name='confirm' type='password' autocomplete='new-password' required minlength='{MIN_PASSWORD}'>
{_tz_field()}
<button type='submit'>Create account</button></form>
<div class='foot'>Stored only as a salted hash on this server.</div>""")


def account_page(user: str, error: str = "", tz: str | None = None, code: str | None = None) -> bytes:
    tz_form = "" if tz is None else f"""<hr class='sep'>
<form method='post' action='/account/timezone' autocomplete='off'>{_tz_field(tz)}
<button type='submit'>Save time zone</button></form>"""
    return _page("Prisma SASE POV Runner · Account", f"""
<div class='tag'>Signed in as <b>{html.escape(user)}</b></div>{_msg(code, error)}
<form method='post' action='/account' autocomplete='off'>
<label for='o'>Current password</label><input id='o' name='current' type='password' autocomplete='current-password' required autofocus>
<label for='p'>New password (at least {MIN_PASSWORD} characters)</label>
<input id='p' name='password' type='password' autocomplete='new-password' required minlength='{MIN_PASSWORD}'>
<label for='c'>Confirm new password</label>
<input id='c' name='confirm' type='password' autocomplete='new-password' required minlength='{MIN_PASSWORD}'>
<button type='submit'>Change password</button></form>{tz_form}
<div class='foot'><a href='/'>Back to the POV Runner</a></div>""")


def validate_new(user: str, password: str, confirm: str) -> str:
    if not user.strip() or len(user.strip()) > 64:
        return "Enter a username (up to 64 characters)."
    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if password != confirm:
        return "The two passwords do not match."
    return ""
