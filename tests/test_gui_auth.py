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
    s, _, b = req("GET", "/setup")
    assert b"name='tz'" in b and b"<option>Asia/Qatar</option>" in b and b"resolvedOptions" in b
    s, _, b = req("POST", "/setup", {"username": "Asad", "password": "correct-horse-1", "confirm": "correct-horse-1",
                                     "tz": "Mars/Olympus"})
    assert s == 400 and b"time zone" in b
    s, h, _ = req("POST", "/setup", {"username": "Asad", "password": "correct-horse-1", "confirm": "correct-horse-1",
                                     "tz": "Asia/Qatar"})
    assert s == 303 and h["Location"] == "/login?e=4"
    stored = json.loads((Path(TMP) / "auth.json").read_text())
    assert stored["tz"] == "Asia/Qatar"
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
    assert s == 200 and len(json.loads(b)["items"]) == 9   # 9 security rules (targets are predefined apps, no app objects)
    assert req("POST", "/api/plan", {"product": "browser", "usecases": ["security"]}, form=False)[0] == 401
    assert req("GET", "/", cookie="pov_session=forged")[1]["Location"] == "/login?e=1"
    # the account page shows and changes the time zone
    s, _, b = req("GET", "/account", cookie=ck)
    assert b"<option selected>Asia/Qatar</option>" in b
    assert req("POST", "/account/timezone", {"tz": "nowhere"}, cookie=ck)[0] == 400
    s, h, _ = req("POST", "/account/timezone", {"tz": "Europe/London"}, cookie=ck)
    assert h["Location"] == "/account?e=7" and gui.AUTH.timezone() == "Europe/London"
    assert req("POST", "/account/timezone", {"tz": "Asia/Qatar"})[1]["Location"] == "/login?e=1"   # signed in only
    from povpush import updates
    updates.account_tz = gui.AUTH.timezone
    assert updates.local_now()[1] == "Europe/London"
    req("POST", "/account/timezone", {"tz": "Asia/Qatar"}, cookie=ck)
    # change password: wrong current, then right
    s, _, b = req("POST", "/account", {"current": "bad", "password": "new-password-22", "confirm": "new-password-22"}, cookie=ck)
    assert s == 400 and b"incorrect" in b
    s, h, _ = req("POST", "/account", {"current": "correct-horse-1", "password": "new-password-22",
                                       "confirm": "new-password-22"}, cookie=ck)
    assert h["Location"] == "/login?e=5"
    assert gui.AUTH.timezone() == "Asia/Qatar", "a password change keeps the time zone"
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


def test_saved_tenants_and_sessions():
    s, h, _ = req("POST", "/login", {"username": "asad", "password": "new-password-22"})
    # the rate limiter from the previous test may still block; reset it
    gui.LIMITER.reset("127.0.0.1")
    s, h, _ = req("POST", "/login", {"username": "asad", "password": "new-password-22"})
    ck = cookie_of(h)
    J = dict(cookie=ck, form=False)
    assert req("POST", "/api/tenants/save", {"name": "bad name!", "client_id": "a@1.iam.panserviceaccount.com",
                                             "client_secret": "x"}, **J)[0] == 400
    assert req("POST", "/api/tenants/save", {"name": "acme", "client_id": "plain"}, **J)[0] == 400   # no secret
    s, _, b = req("POST", "/api/tenants/save", {"name": "acme", "client_id": "sa@4242.iam.panserviceaccount.com",
                                                 "client_secret": "top-secret"}, **J)
    assert s == 200, b
    meta = json.loads(req("GET", "/api/meta", cookie=ck)[2])
    t = [x for x in meta["tenants"] if x["name"] == "acme"][0]
    assert t["tsg_id"] == "4242" and t["source"] == "saved" and b"top-secret" not in json.dumps(meta).encode()
    # update without a secret keeps the stored one
    assert req("POST", "/api/tenants/save", {"name": "acme", "client_id": "sa@4242.iam.panserviceaccount.com"}, **J)[0] == 200
    assert json.loads((Path(TMP) / "gui-state.json").read_text())["tenants"]["acme"]["client_secret"] == "top-secret"
    assert oct((Path(TMP) / "gui-state.json").stat().st_mode)[-3:] == "600"
    # variable edits persist per tenant/product
    assert req("POST", "/api/overrides", {"tenant": "acme", "product": "browser", "vars": {"customer_name": "Acme"}}, **J)[0] == 200
    meta = json.loads(req("GET", "/api/meta", cookie=ck)[2])
    assert meta["overrides"]["acme"]["browser"] == {"customer_name": "Acme"}
    # sessions survive a restart (new Sessions object reading the same file)
    gui.SESSIONS = gui.webauth.Sessions(Path(TMP) / "sessions.json")
    assert req("GET", "/api/meta", cookie=ck)[0] == 200
    assert "pov_session" not in (Path(TMP) / "sessions.json").read_text() and ck.split("=")[1] not in (Path(TMP) / "sessions.json").read_text()
    # delete
    assert req("POST", "/api/tenants/delete", {"name": "acme"}, **J)[0] == 200
    meta = json.loads(req("GET", "/api/meta", cookie=ck)[2])
    assert not [x for x in meta["tenants"] if x["name"] == "acme"] and "acme" not in meta["overrides"]
    print("OK - saved tenants, persisted variables, sessions across restart")


if __name__ == "__main__":
    test_flow()
    test_saved_tenants_and_sessions()
