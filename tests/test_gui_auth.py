"""GUI sign-in flow: setup -> login -> API access -> rate limit -> change password -> logout.

    python tests/test_gui_auth.py
"""

import http.client
import json
import os
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
TMP = tempfile.mkdtemp()
os.environ["POV_DATA"] = TMP
os.environ.pop("POV_GUI_USER", None)
os.environ.pop("POV_GUI_PASSWORD", None)

import gui  # noqa: E402

gui.REQUIRE_AUTH = True
srv = ThreadingHTTPServer(("127.0.0.1", 0), gui.Handler)
PORT = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()


def req(method, path, body=None, cookie=None, form=True):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    data = None
    if body is not None:
        data = urlencode(body) if form else json.dumps(body)
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    c.request(method, path, body=data, headers=headers)
    r = c.getresponse()
    payload = r.read()
    return r.status, dict(r.getheaders()), payload


def cookie_of(h):
    sc = h.get("Set-Cookie", "")
    return sc.split(";")[0] if sc else None


def test_flow():
    assert req("GET", "/healthz")[0] == 200
    s, h, _ = req("GET", "/")
    assert s == 303 and h["Location"] == "/setup", (s, h)
    assert req("GET", "/api/meta")[0] == 401
    assert req("GET", "/login")[1]["Location"] == "/setup"
    # setup validation
    s, _, b = req("POST", "/setup", {"username": "asad", "password": "short", "confirm": "short"})
    assert s == 400 and b"at least" in b
    s, _, b = req("POST", "/setup", {"username": "asad", "password": "correct-horse-1", "confirm": "different-123"})
    assert s == 400 and b"do not match" in b
    s, h, _ = req("POST", "/setup", {"username": "Asad", "password": "correct-horse-1", "confirm": "correct-horse-1"})
    assert s == 303 and h["Location"] == "/login?e=4"
    stored = json.loads((Path(TMP) / "auth.json").read_text())
    assert "correct-horse" not in json.dumps(stored) and stored["iterations"] >= 600000
    assert oct((Path(TMP) / "auth.json").stat().st_mode)[-3:] == "600"
    # setup can't be re-run
    s, h, _ = req("POST", "/setup", {"username": "x", "password": "aaaaaaaaaaaa", "confirm": "aaaaaaaaaaaa"})
    assert h["Location"] == "/login"
    # wrong password
    s, h, _ = req("POST", "/login", {"username": "asad", "password": "nope"})
    assert h["Location"] == "/login?e=2" and not cookie_of(h)
    # right password (username case-insensitive)
    s, h, _ = req("POST", "/login", {"username": "ASAD", "password": "correct-horse-1"})
    ck = cookie_of(h)
    assert h["Location"] == "/" and ck and "HttpOnly" in h["Set-Cookie"] and "SameSite=Strict" in h["Set-Cookie"]
    s, _, b = req("GET", "/api/meta", cookie=ck)
    meta = json.loads(b)
    assert s == 200 and meta["auth"]["user"] == "Asad" and meta["auth"]["can_change"] is True
    s, _, b = req("POST", "/api/plan", {"product": "browser", "usecases": ["security"]}, cookie=ck, form=False)
    assert s == 200 and len(json.loads(b)["items"]) == 15
    assert req("POST", "/api/plan", {"product": "browser", "usecases": ["security"]}, form=False)[0] == 401
    assert req("GET", "/", cookie="pov_session=forged")[1]["Location"] == "/login?e=1"
    # change password: wrong current, then right
    s, _, b = req("POST", "/account", {"current": "bad", "password": "new-password-22", "confirm": "new-password-22"}, cookie=ck)
    assert s == 400 and b"incorrect" in b
    s, h, _ = req("POST", "/account", {"current": "correct-horse-1", "password": "new-password-22",
                                       "confirm": "new-password-22"}, cookie=ck)
    assert h["Location"] == "/login?e=5"
    assert req("GET", "/api/meta", cookie=ck)[0] == 401, "old sessions must end after a password change"
    s, h, _ = req("POST", "/login", {"username": "asad", "password": "new-password-22"})
    ck2 = cookie_of(h)
    assert h["Location"] == "/"
    # logout
    s, h, _ = req("GET", "/logout", cookie=ck2)
    assert h["Location"] == "/login?e=6" and "Max-Age=0" in h["Set-Cookie"]
    assert req("GET", "/api/meta", cookie=ck2)[0] == 401
    # rate limit: 5 failures then blocked even with the right password
    for _ in range(5):
        req("POST", "/login", {"username": "asad", "password": "wrong"})
    s, h, _ = req("POST", "/login", {"username": "asad", "password": "new-password-22"})
    assert h["Location"] == "/login?e=3", h
    print("OK - GUI sign-in: setup, login, API guard, change password, logout, rate limit")


if __name__ == "__main__":
    test_flow()
