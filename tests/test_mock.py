"""Offline end-to-end test against an in-memory fake of the SCM + Prisma Browser APIs.

    python -m pytest tests/  (or)  python tests/test_mock.py
"""

import json
import re
import sys
import uuid
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests  # noqa: E402

from povpush import cli  # noqa: E402


class FakeResp:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body
        self.content = b"" if body is None else json.dumps(body).encode()
        self.text = self.content.decode()
        self.headers = {}

    def json(self):
        return self._body


class FakeTenant(requests.Session):
    def __init__(self):
        super().__init__()
        self.store = {}          # (path, folder) -> {id: obj}
        self.pab = {}            # ptype -> {id: obj}
        self.calls = []
        self.moves = []
        self.pushed = []
        self.published = 0
        self.sections, self.layouts = {}, {}

    def post(self, url, **kw):  # token endpoint
        return FakeResp(200, {"access_token": "tok", "expires_in": 899})

    def request(self, method, url, params=None, json=None, headers=None, timeout=None):
        path = urlparse(url).path
        params = params or {}
        self.last_params = dict(params)
        self.calls.append((method, path, dict(params)))
        if path == "/seb-api/v1/user-groups":
            return FakeResp(200, {"data": [{"id": "0UG01ALLCO", "name": "All Company", "provider": "sso"},
                                           {"id": "0UG01PILOT", "name": "POV Pilot", "provider": "local"}]})
        if path == "/seb-api/v1/users":   # 2,345 users, paged like the real tenant (pageInfo.cursor, max 100 here)
            users = [{"id": "0UR01ASAD", "name": "Asad Raza", "email": "asad@x.com", "provider": "cie", "status": "active"}] + \
                [{"id": f"0UR{i:05d}", "name": f"User {i}", "email": f"u{i}@x.com", "provider": "cie"} for i in range(2344)]
            if int(params.get("limit", 100)) > 100:
                return FakeResp(400, {"error": {"code": "VALIDATION_ERROR", "message": "limit too large"}})
            start = int(params.get("cursor") or 0); n = int(params.get("limit", 100))
            more = start + n < len(users)
            return FakeResp(200, {"data": users[start:start + n],
                                  "pageInfo": {"hasNextPage": more, **({"cursor": str(start + n)} if more else {})}})
        if path == "/cie/directory-sync/v1/domains":
            return FakeResp(200, {"success": True, "result": [{"domain": "asad.local", "type": "Active Directory"},
                                                              {"domain": "personalazure", "type": "Azure"}]})
        if path == "/cie/directory-sync/v1/cache-groups":
            names = {"asad.local": ["Administrators", "Users"],
                     "personalazure": ["All Company", "Agent Proxy Group", "ADND"]}[json["domain"]]
            return FakeResp(200, {"success": True, "result": {"count": len(names), "remains": 0, "data": {"domains": [
                {"domainName": json["domain"], "objects": [{"Common-Name": n} for n in names]}]}}})
        if path == "/config/identity/v1/authentication-profiles":
            return FakeResp(200, {"data": [{"id": "1", "name": "CIE-Azure", "folder": "All",
                                            "method": {"cloud": {"profile_name": "CIE-Azure"}}}]})
        if path == "/v2/api/data-patterns" and method == "GET":   # pattern IDs are different on every tenant
            pats = [{"id": "TENANTCCN0001", "name": "Credit Card Number", "version": 2, "type": "predefined"},
                    {"id": "TENANTSSN0001", "name": "National Id - US Social Security Number - SSN", "version": 3,
                     "type": "predefined"}] + [{"id": f"P{i}", "name": f"Pattern {i}"} for i in range(150)]
            pg, size = int(params.get("page", 0)), int(params.get("size", 25))
            chunk = pats[pg * size:(pg + 1) * size]
            return FakeResp(200, {"content": chunk, "last": (pg + 1) * size >= len(pats), "number": pg})
        if path == "/v1/api/data-profile/create" and method == "POST":   # how SCM's DLP pages create profiles
            assert (headers or {}).get("client-name") == "dlp-micro-app", headers
            if getattr(self, "dlp_v1_broken", False):
                return FakeResp(400, {"statusCode": 400, "message": "Invalid parameter clientName"})
            dp = json["dataProfile"]
            assert dp["type"] == "advanced" and dp["schema_version"] == 2 and "inline" not in dp
            et = dp["detection_rules"][0]["expression_tree"]
            assert et["operator_type"] == "OR" and len(et["sub_expressions"]) == 2
            assert [x["rule_item"]["id"] for x in et["sub_expressions"]] == ["TENANTCCN0001", "TENANTSSN0001"], et
            if getattr(self, "dlp_create_broken", False):
                return FakeResp(500, {"title": "Internal Server Error"})
            v2 = {"name": dp["name"], "profile_type": "advanced", "detection_rules": [
                {"rule_type": "expression_tree", "expression_tree": {**et, "operator_type": "or"}}]}
            r = self.request("POST", "https://api.dlp.paloaltonetworks.com/v2/api/data-profiles", json=v2)
            nid = r.json()["id"]
            self.__dict__.setdefault("dfp", {})["f" + nid] = {"id": "f" + nid, "name": dp["name"], "profile_id": int(nid),
                                                              "rule1": {"action": "alert"}, "file-based": "yes",
                                                              "non-file-based": "no"}
            return FakeResp(201, {"id": int(nid), "name": dp["name"]})
        if path.startswith("/v1/api/data-filtering-profile"):
            dfp = self.__dict__.setdefault("dfp", {})
            if method == "GET" and path == "/v1/api/data-filtering-profile":
                res = [f for f in dfp.values() if params.get("name", "") in f["name"]]
                return FakeResp(200, {"page": {"total_pages": 1}, "resources": res})
            if method == "GET":
                return FakeResp(200, dict(dfp[path.rsplit("/", 1)[-1]]))
            if method == "PUT":
                dfp[json["id"]] = json
                return FakeResp(200, json)
        if path.startswith("/v2/api/data-profiles/") or (path == "/v2/api/data-profiles" and method == "POST"):
            made = self.__dict__.setdefault("dlp_made", {})      # profiles the toolkit creates
            pid = path.rsplit("/", 1)[-1]
            if method == "POST":
                assert "inline" not in json
                if getattr(self, "dlp_create_broken", False):
                    return FakeResp(500, {"title": "Internal Server Error"})
                rule = json["detection_rules"][0]["expression_tree"]
                assert json["profile_type"] == "advanced" and rule["operator_type"] == "or"
                assert {x["rule_item"]["name"] for x in rule["sub_expressions"]} == {
                    "Credit Card Number", "National Id - US Social Security Number - SSN"}
                nid = str(20000000 + len(made))
                made[nid] = {"id": nid, **json}
                # the real tenant syncs E-DLP profiles into SCM as data filtering profiles
                key = ("/config/security/v1/data-filtering-profiles", "Shared")
                did = str(uuid.uuid4())
                self.store.setdefault(key, {})[did] = {"id": did, "name": json["name"], "folder": "Shared"}
                return FakeResp(201, {"id": nid})
            if method == "PUT":
                made[pid].update(json)
                return FakeResp(200, made[pid])
            if method == "DELETE":
                assert not any(json_dumps_has(r, pid) for v in self.pab.values() for r in v.values()), "profile still in use"
                gone = made.pop(pid, None)
                for v in self.store.get(("/config/security/v1/data-filtering-profiles", "Shared"), {}).copy().items():
                    if gone and v[1]["name"] == gone["name"]:
                        del self.store[("/config/security/v1/data-filtering-profiles", "Shared")][v[0]]
                return FakeResp(204)
        if path == "/v2/api/data-profiles":   # Enterprise DLP, paged
            allp = [{"id": str(11995000 + i), "name": f"Profile {i:03d}"} for i in range(130)]
            allp.append({"id": "11999043", "name": "Sensitive Content", "type": "predefined"})
            allp += [{"id": k, "name": v["name"]} for k, v in self.__dict__.get("dlp_made", {}).items()]
            pg, sz = int(params.get("page", 0)), int(params.get("size", 50))
            chunk = allp[pg * sz:(pg + 1) * sz]
            return FakeResp(200, {"content": chunk, "totalPages": -(-len(allp) // sz), "last": (pg + 1) * sz >= len(allp)})
        if path.startswith("/v2/api/endpoint-policies"):   # Endpoint DLP
            pols = self.__dict__.setdefault("edlp", {})
            rid = path[len("/v2/api/endpoint-policies"):].strip("/")
            if method == "GET":
                return FakeResp(200, {"content": list(pols.values()), "last": True})
            if method == "POST":
                for k in ("name", "policyType", "peripheralType", "action", "userScope"):
                    if not json.get(k):
                        return FakeResp(400, {"message": f"{k} is required"})
                if any(p["name"] == json["name"] for p in pols.values()):
                    return FakeResp(409, {"message": "name already exists"})
                nid = str(uuid.uuid4())
                pols[nid] = {**json, "id": nid}
                return FakeResp(201, pols[nid])
            if method == "PUT":
                pols[rid] = {**json, "id": rid}
                return FakeResp(200, pols[rid])
            if method == "DELETE":
                pols.pop(rid, None)
                return FakeResp(204)
        if path == "/v2/api/peripherals":
            return FakeResp(200, {"content": [], "last": True})
        if path.startswith("/seb-api/v1"):
            return self._pab(method, path[len("/seb-api/v1"):], json)
        if path.endswith("candidate:push"):
            self.pushed.append(json)
            return FakeResp(201, {"success": True, "job_id": "42"})
        if path.startswith("/config/operations/v1/jobs/"):
            return FakeResp(200, {"data": [{"id": "42", "status_str": "FIN", "result_str": "OK"}]})
        if path == "/config/setup/v1/folders":
            return FakeResp(200, {"data": [{"name": n} for n in (
                "All Firewalls", "Prisma Access", "Mobile Users Container", "Mobile Users",
                "Mobile Users Explicit Proxy", "Remote Networks", "Service Connections")]})
        m = re.match(r"(.*)/([0-9a-f-]{36}):move$", path)
        if m:
            self.moves.append((m.group(2), json))
            return FakeResp(200, {})
        m = re.match(r"(.*)/([0-9a-f-]{36})$", path)
        if m:
            base, oid = m.groups()
            for (p, f), objs in self.store.items():
                if p == base and oid in objs:
                    if method == "DELETE":
                        del objs[oid]
                        return FakeResp(200, {})
                    objs[oid].update(json)
                    return FakeResp(200, objs[oid])
            return FakeResp(404, {"_errors": [{"message": "not found"}]})
        if path == "/config/objects/v1/applications" and method == "GET":   # predefined App-IDs
            name = params.get("name")
            if name in getattr(self, "missing_appids", ()):
                return FakeResp(404, {"_errors": [{"message": "Object Not Present"}]})
            return FakeResp(200, {"data": [{"name": name}], "total": 1})
        key = (path, params.get("folder"))
        if method == "GET":
            objs = self.store.get(key, {}).values()
            if "name" in params:
                objs = [o for o in objs if o["name"] == params["name"]]
            return FakeResp(200, {"data": list(objs), "total": len(objs)})
        if method == "POST":
            body = dict(json)
            if "name" not in body or "folder" not in body:
                return FakeResp(400, {"_errors": [{"message": "name/folder required"}]})
            if "url-categories" in path and body.get("name") == "FAIL-ME":
                return FakeResp(400, {"_errors": [{"code": "E016", "message": "Invalid Object"}]})
            # real tenants: "Shared" is written into the "Prisma Access" container but is invisible to lookups
            real = "Prisma Access" if body["folder"] == "Shared" else body["folder"]
            if any(o["name"] == body["name"] for o in self.store.get((path, real), {}).values()):
                return FakeResp(400, {"errorType": "Operation Failed", "errors": [{"type": "OBJECT_ALREADY_EXISTS",
                                      "message": f"Object already exists - container/entry[@name='{real}']"}]})
            body["id"] = str(uuid.uuid4())
            self.store.setdefault((path, real), {})[body["id"]] = body
            return FakeResp(201, body)
        return FakeResp(405, {})

    CATALOG = ["OpenAI ChatGPT", "Claude AI", "Perplexity AI", "DeepSeek Chat", "Facebook", "X formerly Twitter",
               "Twitter", "LinkedIn", "Reddit", "Instagram", "Dropbox", "Mega", "Box", "WeTransfer", "Filemail"]

    def _layout(self, ptype):
        """Rulebase order (rules + sections) kept in step with the rules dict: new rules go on top, deleted ones drop out."""
        rules = self.pab.setdefault(ptype, {})
        lay = self.layouts.setdefault(ptype, [])
        known = {e["id"] for e in lay}
        lay[:] = [e for e in lay if e["type"] == "Section" or e["id"] in rules]
        new = [{"type": "Rule", "id": k, "sectionId": None} for k in rules if k not in known]
        lay[0:0] = new
        return lay

    def _pab(self, method, path, body):
        if path == "/applications" and method == "GET":   # catalog search (substring match, like the real API)
            q = (self.last_params.get("name") or "").lower()
            urls = {"OpenAI ChatGPT": ["*://chatgpt.com/*", "*://chat.openai.com/*"], "Claude AI": ["*://*.claude.ai/*"],
                    "Perplexity AI": ["*://perplexity.ai/*"], "DeepSeek Chat": ["*://chat.deepseek.com/*"],
                    "Mega": ["*://help.mega.io/*"]}
            return FakeResp(200, {"data": [{"type": "catalog", "id": "0APCAT" + n.upper().replace(" ", "")[:20], "name": n,
                                            "catalog_name": n.lower().replace(" ", "-"),
                                            "urls": urls.get(n, [f"*://*.{n.split()[0].lower()}.com/*"])}
                                           for n in self.CATALOG if q in n.lower() and n not in getattr(self, "no_catalog", ())]})
        md = re.match(r"/device-groups(?:/(.+))?$", path)
        if md:   # device groups (posture)
            dgs = self.pab.setdefault("_dgs", {})
            gid = md.group(1)
            if method == "GET":
                return FakeResp(200, {"data": list(dgs.values()), "pageInfo": {"hasNextPage": False}})
            if method == "POST":
                assert body["platform"] in ("Desktop Browser", "Mobile Browser", "Browser Extension", "Chromebook")
                w = body["attributes"]["osVersion"]["windows"]
                if w["any"] is not True:   # the posture group; the other one is "every Windows device"
                    assert w["versions"][0]["major"] in ("10", "11"), w
                    assert body["attributes"]["firewall"] == {"enabled": True, "negate": False, "anyVendor": True}
                nid = "0DG" + uuid.uuid4().hex[:24]
                dgs[nid] = {"id": nid, **body}
                return FakeResp(201, {"id": nid, "deviceGroupId": nid})
            if method == "PATCH":
                dgs[gid].update(body)
                return FakeResp(200, {"id": gid})
            if method == "DELETE":
                dgs.pop(gid, None)
                return FakeResp(204)
        mt = re.match(r"/applications/type/(private|non-web)(?:/(.+))?$", path)
        if mt:   # private (internal web) and non-web (RDP / SSH) applications
            typ, aid = mt.groups()
            apps = self.pab.setdefault("_apps_" + typ, {})
            if method == "GET":
                return FakeResp(200, {"data": list(apps.values())})
            if method == "POST":
                assert body["type"] == typ
                if typ == "private":
                    assert body["primaryUrl"] and all(isinstance(u, dict) for u in body["urls"]) and "cidrs" not in body
                else:
                    assert body["protocol"] in ("rdp", "ssh") and body["address"] and isinstance(body["port"], str)
                nid = "0AP" + uuid.uuid4().hex[:24]
                apps[nid] = {"id": nid, "name": body["name"], "type": typ, **{k: body[k] for k in ("protocol", "address", "port") if k in body}}
                return FakeResp(201, {"id": nid})
            if method == "DELETE":
                apps.pop(aid, None)
                return FakeResp(204)
            if method == "PATCH":
                apps[aid].update({k: v for k, v in body.items() if k != "type"})
                return FakeResp(200, {"id": aid})
        if path.startswith("/applications/type/custom"):
            apps = self.pab.setdefault("_apps", {})
            parts = path.split("/")
            if method == "GET":
                return FakeResp(200, {"data": list(apps.values())})
            if method == "POST":
                assert body["type"] == "custom" and all(isinstance(u, dict) for u in body["urls"])
                nid = "0AP" + uuid.uuid4().hex[:24]
                apps[nid] = {"id": nid, "name": body["name"], "type": "custom"}
                return FakeResp(201, {"id": nid})
            if method == "DELETE":
                apps.pop(parts[-1], None)
                return FakeResp(204)
            if method in ("PATCH", "PUT"):
                apps.setdefault(parts[-1], {"id": parts[-1], "type": "custom"}).update({"name": body.get("name", apps.get(parts[-1], {}).get("name"))})
                return FakeResp(200, {"id": parts[-1]})
        if path == "/configuration-management/draft/publish":
            self.published += 1
            return FakeResp(201, {"version": self.published})
        ms = re.match(r"/policy/([a-z-]+)/(sections|positions)(?:/(.+))?$", path)
        if ms:   # rulebase sections + PATCH positions (moves applied in order, like the real API)
            ptype, what, sid = ms.groups()
            rules = self.pab.setdefault(ptype, {})
            secs = self.sections.setdefault(ptype, {})
            lay = self._layout(ptype)
            if what == "sections" and method == "POST":
                nid = "0SR" + uuid.uuid4().hex[:24]
                secs[nid] = {"id": nid, "name": body["name"]}
                lay.insert(0, {"type": "Section", "id": nid, "sectionId": None})
                return FakeResp(201, {"id": nid})
            if what == "sections" and method == "DELETE":
                assert not any(e.get("sectionId") == sid for e in lay), "section still holds rules"
                secs.pop(sid, None)
                self.layouts[ptype] = [e for e in lay if e["id"] != sid]
                return FakeResp(204)
            if what == "positions" and method == "PATCH":
                assert len(body["moves"]) <= 100
                for mv in body["moves"]:
                    subj, tgt = mv["subject"], mv["target"]
                    if subj["type"] == "Section":
                        block = [e for e in lay if e["id"] == subj["id"] or e.get("sectionId") == subj["id"]]
                        lay[:] = [e for e in lay if e not in block]
                        assert tgt["position"] == "top" and tgt.get("sectionId") is None
                        lay[0:0] = block
                    else:
                        e = next(x for x in lay if x["id"] == subj["id"])
                        lay.remove(e)
                        e["sectionId"] = tgt.get("sectionId")
                        assert tgt["position"] == "bottom" and e["sectionId"] in secs
                        idx = max(k for k, x in enumerate(lay) if x["id"] == e["sectionId"] or x.get("sectionId") == e["sectionId"])
                        lay.insert(idx + 1, e)
                self.pab[ptype] = {e["id"]: rules[e["id"]] for e in lay if e["type"] == "Rule"}
                return FakeResp(200, {"message": "Positions updated successfully", "itemsUpdated": len(body["moves"])})
            return FakeResp(405, {})
        m = re.match(r"/policy/([a-z-]+)(?:/rules(?:/(.+))?)?$", path)
        assert m, f"unexpected Prisma Browser path {method} {path}"
        ptype, oid = m.group(1), m.group(2)
        rules = self.pab.setdefault(ptype, {})
        if method == "GET" and not path.endswith("/rules") and oid is None:
            secs = self.sections.get(ptype, {})
            out = []
            for e in self._layout(ptype):
                if e["type"] == "Section":
                    out.append({"type": "Section", "id": e["id"], "name": secs[e["id"]]["name"]})
                else:
                    out.append({"type": "Rule", "id": e["id"], "name": rules[e["id"]]["name"], "sectionId": e["sectionId"]})
            return FakeResp(200, {"data": out})
        if method == "GET" and oid:
            return FakeResp(200, {"id": oid, **tenant_shape(rules.get(oid, {}))})

        def validate(rule):
            """the real tenant's checks: evidence type, unlicensed controls, DLP profile + scanning controls"""
            if getattr(self, "reject_evidence", False) and (rule.get("tracking") or {}).get("evidenceType"):
                return FakeResp(400, {"error": {"message": "Invalid request: validate: invalid: tracking (invalid: evidenceType (invalid value: screenshots))"}})
            for k in ("localNetworkAccessRestrictions", "developerToolsOnWebPages", "userDataDirectoryProtection"):
                if k in (rule.get("controls") or {}) or k in (rule.get("dataControls") or {}):
                    return FakeResp(403, {"error": {"code": "FORBIDDEN", "message": f"{k} is not available for this tenant"}})
            dlp = rule.get("dlp") or {}
            if (dlp.get("profileId") or dlp.get("profile")) and getattr(self, "reject_genai_with_dlp", False) \
                    and "genAIPrompt" in (rule.get("dataControls") or {}):
                return FakeResp(400, {"error": {"code": "VALIDATION_ERROR", "message": "the selected data profile is not "
                                      "compatible with one or more of the configured data controls"}})
            if (dlp.get("profileId") or dlp.get("profile")) and "maliciousFileProtection" in (rule.get("dataControls") or {}):
                return FakeResp(400, {"error": {"code": "VALIDATION_ERROR", "message": "the selected data profile is not "
                                      "compatible with one or more of the configured data controls"}})
            return None

        def url_input(b):
            """rule input wants urls as [{"url": ...}] (reads return plain strings); header/UA controls: no wildcards"""
            ctl = b.get("dataControls") or {}
            if "customHttpHeader" in ctl or "userAgent" in ctl:
                for seg in (b.get("applications") or {}).values():
                    for u in (seg.get("specific") or {}).get("urls") or []:
                        if "://*." in (u.get("url", "") if isinstance(u, dict) else u):
                            return FakeResp(400, {"error": {"code": "VALIDATION_ERROR", "message": "control validation error: URL "
                                                  "parsing errors:\n" + str(u) + ": invalid domain, wildcard not supported\n"}})
            for seg in (b.get("applications") or {}).values():
                for u in (seg.get("specific") or {}).get("urls") or []:
                    if not isinstance(u, dict):   # real API: decode UrlInput: "{" expected
                        return FakeResp(400, {"error": {"code": "VALIDATION_ERROR", "message": 'decode UrlInput: "{" expected'}})
                    assert u["url"].startswith("*://") and u["url"].endswith("/*"), u
            return None

        if method == "POST":
            refs = json.dumps(body)
            assert "@app:" not in refs, "unresolved app reference sent to API"
            assert '"catalogApps"' not in refs and '"sites"' not in refs, "pack shorthand sent to API"
            bad = url_input(body)
            if bad:
                return bad
            for k in ("name", "mode"):
                if k not in body:
                    return FakeResp(400, {"message": f"{k} required"})
            if ptype == "access-and-data" and not body.get("tracking"):   # real API: tracking (field required)
                return FakeResp(400, {"error": {"code": "VALIDATION_ERROR", "message": "invalid: tracking (field required)"}})
            bad = validate(body)
            if bad:
                return bad
            nid = "0RL" + uuid.uuid4().hex[:24]
            # real API: a new rule is inserted at the TOP of its rulebase (position 1)
            self.pab[ptype] = {nid: dict(body), **rules}
            return FakeResp(201, {"id": nid})
        if method == "DELETE":
            rules.pop(oid, None)
            return FakeResp(204)
        if method == "PATCH":
            bad = url_input(body)
            if bad:
                return bad
            merged = {**rules[oid], **body}       # real PATCH keeps omitted fields
            bad = validate(merged)
            if bad:
                return bad
            rules[oid] = merged
            return FakeResp(200, {"id": oid})
        return FakeResp(405, {})


def json_dumps_has(obj, needle):
    return needle in json.dumps(obj)


def tenant_shape(rule: dict) -> dict:
    """What the real tenant echoes on GET: URLs as plain strings, user groups as {id, name}, full scope blocks."""
    import copy
    r = copy.deepcopy(rule)
    def walk(o):
        if isinstance(o, dict):
            for k, v in list(o.items()):
                if k == "urls" and isinstance(v, list):
                    o[k] = [u["url"] if isinstance(u, dict) and "url" in u else u for u in v]
                elif k == "userGroups" and isinstance(v, list):
                    o[k] = [g if isinstance(g, dict) else {"id": g, "name": "Group " + str(g)} for g in v]
                else:
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(r)
    sc = r.setdefault("scope", {})
    sc.setdefault("users", {"isAny": True})
    sc["users"].setdefault("excludedUsers", []); sc["users"].setdefault("excludedUserGroups", [])
    for k in ("deviceGroups", "publicIps", "privateIps", "locations"):
        sc.setdefault(k, {"isAny": True, k: []})
    return r


def run(fake, argv, monkey_env, product="access"):
    import povpush.auth as auth
    orig = auth.requests.Session
    auth.requests.Session = lambda: fake
    try:
        cli.main(argv, product=product)
    except SystemExit as e:
        return e.code
    finally:
        auth.requests.Session = orig
    return 0


def test_end_to_end(tmp_path=None):
    import os
    tmp = Path(tmp_path or "/tmp/povpush-test")
    tmp.mkdir(exist_ok=True)
    os.environ.update(SCM_TSG_ID="1234567890", SCM_CLIENT_ID="sa@1234567890.iam.panserviceaccount.com",
                      SCM_CLIENT_SECRET="x")
    fake = FakeTenant()
    common = ["--report-dir", str(tmp), "-y"]

    rc = run(fake, ["apply", "-u", "all", "--push"] + common, None)
    assert rc in (0, None), rc
    n_scm = sum(len(v) for v in fake.store.values())
    n_pab = sum(len(v) for v in fake.pab.values())
    assert n_scm == 32 and n_pab == 0, (n_scm, n_pab)   # + the synced <suffix>-profile data filtering profile
    assert [m["name"] for m in fake.dlp_made.values()] == ["POV890-profile"]   # created once, before the profile groups
    groups = {o["name"]: o for (p, f), v in fake.store.items() if p.endswith("profile-groups") for o in v.values()}
    assert groups["DLP-Profile-Group-POV890"]["data_filtering"] == ["POV890-profile"], groups["DLP-Profile-Group-POV890"]
    gen = [o for (p, f), v in fake.store.items() if p.endswith("security-rules") for o in v.values()
           if o["name"].startswith("GenAI-Sanctioned-Allow-")][0]
    assert gen["application"] == ["ms-office365-copilot", "bing-copilot-search", "google-gemini"] and gen["category"] == ["any"], gen
    # an App-ID this tenant doesn't have is left out with a note; the rule is still created
    f2 = FakeTenant(); f2.missing_appids = {"no-such-app"}
    assert run(f2, ["apply", "-u", "genai", "--var", "sanctioned_ai_apps=['google-gemini','no-such-app']"] + common, None) in (0, None)
    g2 = [o for (p, f), v in f2.store.items() if p.endswith("security-rules") for o in v.values()
          if o["name"].startswith("GenAI-Sanctioned-Allow-")][0]
    assert g2["application"] == ["google-gemini"], g2["application"]
    # default folder is Prisma Access: objects there, push to both deployments
    assert fake.pushed == [{"folders": ["Mobile Users", "Remote Networks"], "description": fake.pushed[0]["description"]}]
    assert {f for (p, f), v in fake.store.items() if v and "data-filtering" not in p} == {"Prisma Access"}
    assert fake.published == 0
    # move-to-top called for every rule, last-wanted first
    assert len(fake.moves) == 12
    sec_rules = {o["id"]: o["name"] for (p, f), objs in fake.store.items() if p.endswith("security-rules")
                 for o in objs.values()}
    first_moved = next(sec_rules[m[0]] for m in fake.moves if m[0] in sec_rules)
    assert first_moved == "Internet-Allow-Inspected-POV890", first_moved  # TSG ..890 -> suffix POV890; moved first => ends lowest
    # every POST for rules carried position=pre
    assert all(c[2].get("position") == "pre" for c in fake.calls if c[0] == "POST" and "rules" in c[1] and ":move" not in c[1]
               and c[1].startswith("/config"))

    # idempotent re-run: nothing new created
    before = n_scm
    rc = run(fake, ["apply", "-u", "all"] + common, None)
    assert sum(len(v) for v in fake.store.values()) == before

    # cleanup removes everything, including the custom URL category older versions made for sanctioned AI
    cat_path = next(p for (p, f) in fake.store if p.endswith("url-categories"))
    oid = "00000000-0000-4000-8000-000000000001"
    fake.store[(cat_path, "Prisma Access")][oid] = {"id": oid, "name": "Sanctioned-AI-POV890", "folder": "Prisma Access"}
    rc = run(fake, ["cleanup", "-u", "all", "-y", "--push"], None)
    assert sum(len(v) for v in fake.store.values()) == 0
    assert sum(len(v) for v in fake.pab.values()) == 0
    reports = list(tmp.glob("*.md"))
    assert reports, "report not written"
    print("OK - end-to-end mock test passed;", len(reports), "report(s) in", tmp)


def test_dlp_profile_fallback():
    """When the DLP API refuses to create the POV profile, Browser rules and Access profile groups use the predefined
    Sensitive Content profile, so nothing that needs DLP is left out."""
    import io
    import os
    from contextlib import redirect_stdout
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant(); fake.dlp_create_broken = True
    with redirect_stdout(io.StringIO()):
        rc = run(fake, ["apply", "-u", "all", "-y", "--report-dir", "/tmp/povpush-test"], None, product="browser")
    assert rc in (0, None), rc
    dlp_rules = [r for r in fake.pab["access-and-data"].values() if r.get("dlp")]
    assert len(dlp_rules) == 4 and all(r["dlp"] == {"profileId": "11999043"} for r in dlp_rules)
    fake = FakeTenant(); fake.dlp_create_broken = True
    with redirect_stdout(io.StringIO()):
        rc = run(fake, ["apply", "-u", "all", "--push", "-y", "--report-dir", "/tmp/povpush-test"], None)
    groups = {o["name"]: o for (p, f), v in fake.store.items() if p.endswith("profile-groups") for o in v.values()}
    dlpg = [g for n, g in groups.items() if n.startswith("DLP-Profile-Group")][0]
    assert dlpg["data_filtering"] == ["Sensitive Content"], dlpg
    print("OK - DLP profile fallback to Sensitive Content")


def test_browser():
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    common = ["--report-dir", "/tmp/povpush-test", "-y"]
    rc = run(fake, ["apply", "-u", "all"] + common, None, product="browser")
    assert rc in (0, None), rc
    counts = {k: len(v) for k, v in fake.pab.items()}
    # masking + typing guard need a DLP profile (pab_dlp) -> 14 of 16 access rules (scanning is inside every allow rule; one contrast rule without it)
    assert counts == {"_apps_private": 1, "_apps_non-web": 2, "_dgs": 2, "sign-in": 3, "access-and-data": 30,
                      "security": 9, "customization": 5}, counts
    # zero trust: posture rule scoped to the device group, just-in-time admin approval, extension handoff
    rules = {r["name"]: r for r in fake.pab["access-and-data"].values()}
    dgs = {g["name"]: i for i, g in fake.pab["_dgs"].items()}
    dg_id = dgs["PAB-Posture-Windows-POV"]
    signin = {r["name"]: r for r in fake.pab["sign-in"].values()}
    assert signin["PAB-SignIn-Posture-OK-POV"]["scope"]["deviceGroups"]["deviceGroups"] == [dg_id]
    fail = signin["PAB-SignIn-Posture-Fail-POV"]
    assert fail["action"] == "block" and fail["scope"]["deviceGroups"]["deviceGroups"] == [dgs["PAB-Windows-Devices-POV"]]
    allow = rules["PAB-Posture-Allow-Sensitive-POV"]
    assert allow["scope"]["deviceGroups"] == {"isAny": False, "deviceGroups": [dg_id]}, allow["scope"]
    assert rules["PAB-Extension-Handoff-POV"]["applications"]["saas"]["specific"]["urls"][-2:] == [{"url": "*://dlptest.com/*"}, {"url": "*://*.dlptest.com/*"}]
    block = rules["PAB-Posture-Block-Sensitive-POV"]
    assert block["scope"]["deviceGroups"] == {"isAny": False, "deviceGroups": [dgs["PAB-Windows-Devices-POV"]]}, block["scope"]
    assert rules["PAB-Posture-Block-Sensitive-POV"]["access"]["action"] == "block"
    jit = rules["PAB-JIT-Admin-Approval-POV"]["access"]
    assert jit["userPrompt"] == {"mode": "adminApproval", "durationMinutes": "60"}, jit
    assert all(rules[n]["access"]["openInPrismaBrowser"] == {"redirectToPrismaBrowser": True, "autoRedirectToPrismaBrowser": False}
               for n in ("PAB-JIT-Admin-Approval-POV", "PAB-Posture-Allow-Sensitive-POV", "PAB-Extension-Handoff-POV"))
    # the DLP data profile is created (credit card OR SSN) and every DLP rule uses it
    made = list(fake.dlp_made.values())
    assert [m["name"] for m in made] == ["POV-profile"]
    f = [x for x in fake.dfp.values() if x["name"] == "POV-profile"][0]   # block + non-file, as set in SCM
    assert f["rule1"]["action"] == "block" and f["non-file-based"] == "yes", f
    dlp_rules = [r for r in fake.pab["access-and-data"].values() if r.get("dlp")]
    assert len(dlp_rules) == 4 and all(r["dlp"] == {"profileId": made[0]["id"]} for r in dlp_rules), [r["dlp"] for r in dlp_rules]
    # private web app + RDP + SSH, each rule targets them by ID
    pr = {r["name"]: r for r in fake.pab["access-and-data"].values()}
    nonweb = pr["PAB-Private-Remote-Access-POV"]["applications"]["nonWeb"]["specific"]["applicationIds"]
    assert sorted(fake.pab["_apps_non-web"][i]["protocol"] for i in nonweb) == ["rdp", "ssh"]
    assert pr["PAB-Private-Web-Access-POV"]["applications"]["private"]["specific"]["applicationIds"] == list(fake.pab["_apps_private"])
    assert fake.published == 1
    # rules are grouped into sections by control type, in pack order, POV sections on top
    lay = fake.layouts["access-and-data"]
    secs = fake.sections["access-and-data"]
    names = [secs[e["id"]]["name"] for e in lay if e["type"] == "Section"]
    assert names == ["Threat Prevention - POV", "Zero Trust Access - POV", "Access & Login Control - POV", "Content Filtering - POV", "Private Access - POV", "Sensitive App Protection - POV",
                     "Upload Control - POV", "Social Media - POV", "Generative AI - POV", "Demo & Testing - POV",
                     "Any Site (catch-all) - POV"], names
    rule_sec = {fake.pab["access-and-data"][e["id"]]["name"]: secs[e["sectionId"]]["name"] for e in lay if e["type"] == "Rule"}
    assert rule_sec["PAB-GenAI-Prompt-Logging-POV"] == "Generative AI - POV" and rule_sec["PAB-Block-Site-POV"] == "Access & Login Control - POV"
    assert list(fake.pab["access-and-data"].values())[-1]["name"] == "PAB-Social-Login-Restrict-POV"   # catch-all stays last
    assert [secs2["name"] for secs2 in fake.sections["security"].values()] and len(fake.sections["security"]) == 3
    # controls the tenant isn't licensed for are left out, the rule is still created
    dev = [r for r in fake.pab["security"].values() if r["name"].startswith("PAB-Sec-Device-APIs")][0]
    assert "localNetworkAccessRestrictions" not in dev["controls"] and "webUsbApi" in dev["controls"]
    dl = [r for r in fake.pab["access-and-data"].values() if r["name"].startswith("PAB-Sensitive-DevTools-Downloads")][0]
    assert "developerToolsOnWebPages" not in dl["dataControls"] and "fileProtection" in dl["dataControls"]
    assert not any(p.startswith("/config") for _, p, _ in fake.calls), "browser tool must not call SCM"
    # every public application is matched by URL (no App-ID / catalog lookup); no custom apps created
    ad = {r["name"]: r["applications"]["saas"]["specific"] for r in fake.pab["access-and-data"].values()
          if r["applications"].get("saas", {}).get("accessMode") == "specific"}
    assert ad["PAB-GenAI-Justify-POV"] == {"urls": [{"url": u} for h in ("chatgpt.com", "chat.openai.com", "claude.ai", "perplexity.ai")
                                                    for u in (f"*://{h}/*", f"*://*.{h}/*")]}, \
    ad["PAB-GenAI-Justify-POV"]   # DeepSeek is redirected to the sanctioned tool instead
    assert ad["PAB-Redirect-To-Sanctioned-POV"] == {"urls": [{"url": "*://deepseek.com/*"}, {"url": "*://*.deepseek.com/*"}]}
    assert ad["PAB-Block-Site-POV"] == {"urls": [{"url": "*://example.org/*"}, {"url": "*://*.example.org/*"}]}
    assert ad["PAB-Header-UserAgent-POV"] == {"urls": [{"url": "*://httpbin.org/*"}]}   # exact host only for header/UA
    # GenAI prompt collection: every GenAI rule plus one rule for the whole AI category
    allr = {r["name"]: r for r in fake.pab["access-and-data"].values()}
    for n in ("PAB-GenAI-Justify-POV", "PAB-GenAI-No-Paste-POV", "PAB-GenAI-Prompt-Logging-POV"):
        assert allr[n]["tracking"].get("shouldLogGenAiPrompt") is True and allr[n]["dataControls"]["genAIPrompt"] == {"action": "allow"}, n
        assert "genai" not in allr[n]
    assert allr["PAB-GenAI-Prompt-Logging-POV"]["applications"]["saas"]["specific"] == {"webClassifications": ["ArtificialIntelligence"]}
    assert "shouldLogGenAiPrompt" not in allr["PAB-Block-Site-POV"].get("tracking", {})
    # malicious URL categories blocked (best practice), redirect, corporate-only login with CIE user domains
    mal = allr["PAB-Block-Malicious-Categories-POV"]
    assert mal["access"]["action"] == "block" and {"Malware", "Phishing", "CommandAndControl"} <= set(
        mal["applications"]["saas"]["specific"]["webClassifications"])
    red = allr["PAB-Redirect-To-Sanctioned-POV"]
    assert red["access"]["enforceRedirect"]["url"] == "https://copilot.microsoft.com" and "maliciousFileProtection" not in red.get("dataControls", {})
    lg = allr["PAB-Login-Corp-Accounts-POV"]
    assert lg["loginControls"]["formLogin"] == {"action": "allowSpecificDomains", "domains": ["@x.com"]}, lg["loginControls"]
    assert {"url": "*://accounts.google.com/*"} in lg["applications"]["saas"]["specific"]["urls"]
    # catch-all sets every login control, so login events no longer fall through to the tenant baseline
    assert set(allr["PAB-Social-Login-Restrict-POV"]["loginControls"]) == {"socialLogin", "formLogin", "idpLogin", "passkeyLogin"}
    sec = {r["name"]: r for r in fake.pab["security"].values()}
    assert sec["PAB-Sec-Extensions-POV"]["controls"]["allowedOrBlockedExtensions"]["extensions"] == [{"id": "fcoeoabgfenejglbffodgkkbkcdhcgfn"}]
    # contrast rule switches scanning OFF explicitly (otherwise the catch-all's scanning applies to the EICAR site)
    assert allr["PAB-Scan-Off-Contrast-POV"]["dataControls"] == {"maliciousFileProtection": {"action": "disable"},
                                                                 "livePageScanning": {"action": "disable"}}
    st = ad["PAB-Storage-Upload-Block-POV"]
    assert "applicationIds" not in st and {"*://mega.nz/*", "*://*.dropbox.com/*"} <= {u["url"] for u in st["urls"]}, st
    assert not any(p == "/applications" for _, p, _ in fake.calls), "catalog (App-ID) lookup still used"
    # an old "<x>_apps" override still works: its hosts are added to the URL list
    fake2 = FakeTenant()
    assert run(fake2, ["apply", "-u", "access-data", "--var", "genai_unsanctioned_apps=['Gemini (gemini.google.com)']"]
               + common, None, product="browser") in (0, None)
    g = [r for r in fake2.pab["access-and-data"].values() if r["name"] == "PAB-GenAI-Justify-POV"][0]["applications"]["saas"]["specific"]
    assert {"url": "*://gemini.google.com/*"} in g["urls"] and {"url": "*://claude.ai/*"} in g["urls"], g
    assert "_apps" not in fake2.pab
    assert "_apps" not in fake.pab
    # monitor mode + optional rules via variables
    rc = run(fake, ["apply", "-u", "access-data", "--mode", "monitor", "--var", "pab_corp_email_domains=['@acme.com']"]
             + common, None, product="browser")
    assert len(fake.pab["access-and-data"]) == 30
    # custom apps left by older versions are swept by cleanup; the customer's own apps stay
    fake.pab["_apps"] = {i: {"id": i, "name": n, "type": "custom"} for i, n in
                         (("0APA", "PAB-Social-Media-POV"), ("0APB", "POV-PAB-Blocked-Site"), ("0APC", "Customer-CRM"))}
    rc = run(fake, ["cleanup", "-u", "all", "-y"], None, product="browser")
    assert [a["name"] for a in fake.pab.pop("_apps").values()] == ["Customer-CRM"]
    assert all(not v for v in fake.sections.values()), fake.sections   # empty POV sections are removed too
    assert fake.dlp_made, "the POV DLP data profile is kept by cleanup (reusable)"
    # cleanup with a selection, like the GUI sends: emptied sections go, a section still holding a rule stays
    fs = FakeTenant()
    assert run(fs, ["apply", "-u", "access-data", "-y", "--report-dir", "/tmp/povpush-test"], None, product="browser") in (0, None)
    picks = [r["name"] for r in fs.pab["access-and-data"].values() if r["name"] != "PAB-Block-Site-POV"]
    argv = ["cleanup", "-u", "access-data", "-y"] + [x for n in picks for x in ("--only", n)]
    assert run(fs, argv, None, product="browser") in (0, None)
    left = [v["name"] for v in fs.sections["access-and-data"].values()]
    assert left == ["Access & Login Control - POV"], left   # holds the unticked Block-Site rule
    assert all(len(v) == 0 for v in fake.pab.values()), {k: len(v) for k, v in fake.pab.items()}
    assert fake.published == 3
    print("OK - Prisma Browser apply/refs/publish/cleanup")


def test_only_selection():
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    common = ["--report-dir", "/tmp/povpush-test", "-y"]

    def objs(fake, suffix):
        return [o["name"] for (p, f), v in fake.store.items() if p.endswith(suffix) for o in v.values()]

    fake = FakeTenant()
    # 1. one rule -> the rule + the tags it references, nothing else
    rc = run(fake, ["apply", "-u", "all", "--only", "Block-QUIC-POV"] + common, None)
    assert rc in (0, None), rc
    assert objs(fake, "security-rules") == ["Block-QUIC-POV"], objs(fake, "security-rules")
    assert sorted(objs(fake, "/tags")) == ["Block-POV", "Demo-POV"]
    assert sum(len(v) for v in fake.store.values()) == 3
    # 2. a rule with a deep dependency chain (rule -> profile group -> URL profile -> custom categories)
    rc = run(fake, ["apply", "-u", "all", "--only", "DLP-Exfil-Channels-POV"] + common, None)
    assert "DLP-Profile-Group-POV" in objs(fake, "profile-groups")
    assert "URL-Filtering-POV" in objs(fake, "url-access-profiles")
    assert sorted(objs(fake, "url-categories")) == ["Custom-Allow-List-POV", "Custom-Block-List-POV"]
    # 3. everything, then a partial re-push of the catch-all: ALL POV rules re-ordered, catch-all lowest
    run(fake, ["apply", "-u", "all"] + common, None)
    before = len(fake.moves)
    run(fake, ["apply", "-u", "all", "--only", "Internet-Allow-Inspected-POV"] + common, None)
    moved = fake.moves[before:]
    sec = {o["id"]: o["name"] for (p, f), v in fake.store.items() if p.endswith("security-rules") for o in v.values()}
    sec_moved = [sec[m[0]] for m in moved if m[0] in sec]
    assert len(sec_moved) == 10, sec_moved
    assert sec_moved[0] == "Internet-Allow-Inspected-POV" and sec_moved[-1] == "Block-Malicious-IPs-POV", sec_moved
    # 4. cleanup --only deletes exactly the pick, not the objects it uses
    run(fake, ["cleanup", "-u", "all", "--only", "Block-QUIC-POV", "-y"], None)
    assert "Block-QUIC-POV" not in objs(fake, "security-rules") and len(objs(fake, "security-rules")) == 9
    assert sorted(objs(fake, "/tags")) == ["Allow-POV", "Block-POV", "Demo-POV"]
    # 5. Prisma Browser: one access rule + one security rule -> just those two (targets are predefined apps, no objects)
    fb = FakeTenant()
    rc = run(fb, ["apply", "-u", "all", "--only", "*GenAI-No-Paste*,PAB-Sec-Network-POV"] + common, None, product="browser")
    counts = {k: len(v) for k, v in fb.pab.items() if v}
    assert counts == {"access-and-data": 1, "security": 1}, counts
    assert fb.published == 1
    # 6. a pattern that matches nothing fails cleanly
    assert run(FakeTenant(), ["apply", "-u", "all", "--only", "nope"] + common, None) not in (0, None)
    print("OK - --only: single rule, dependency chain, re-ordering, partial cleanup, Prisma Browser subset")


def test_tsg_from_client_id():
    import os
    from povpush.cli import tsg_from_client_id, load_tenant
    assert tsg_from_client_id("povpush@1234567890.iam.panserviceaccount.com") == "1234567890"
    assert tsg_from_client_id("POV@42.IAM.PanServiceAccount.com ") == "42"
    assert tsg_from_client_id("some-client-id") == ""

    class A:  # minimal args
        tenant = None
        config = "/nonexistent"
    for k in ("SCM_TSG_ID", "SCM_CLIENT_ID", "SCM_CLIENT_SECRET"):
        os.environ.pop(k, None)
    os.environ.update(SCM_CLIENT_ID="sa@1795683.iam.panserviceaccount.com", SCM_CLIENT_SECRET="s")
    assert load_tenant(A())["tsg_id"] == "1795683"
    os.environ["SCM_TSG_ID"] = "999"            # explicit wins
    assert load_tenant(A())["tsg_id"] == "999"
    os.environ.pop("SCM_TSG_ID")
    # end to end: token request is scoped to the derived TSG
    fake = FakeTenant()
    seen = {}
    orig = fake.post
    fake.post = lambda url, **kw: (seen.update(kw.get("data") or {}), orig(url, **kw))[1]
    rc = run(fake, ["test"], None)
    assert seen.get("scope") == "tsg_id:1795683", seen
    # a client ID without a TSG and no tsg_id: clear error, no token request
    os.environ["SCM_CLIENT_ID"] = "plain-id"
    seen.clear()
    rc = run(fake, ["test"], None)
    assert rc not in (0, None) and not seen
    print("OK - TSG ID derived from the client ID")


def test_failure_blocks_push():
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    rc = run(fake, ["apply", "-u", "baseline", "--push", "--var", "prefix=FAIL", "-y",
                    "--report-dir", "/tmp/povpush-test",
                    "--var", "demo_blocked_urls=[x]"], None)
    # force a failure by naming a url category FAIL-ME
    fake2 = FakeTenant()
    import povpush.engine as eng
    orig = eng.render

    def bad_render(v, vars_):
        r = orig(v, vars_)
        if isinstance(r, dict) and r.get("name") == "Custom-Block-List-FAIL":
            r["name"] = "FAIL-ME"
        return r
    eng.render = bad_render
    try:
        rc = run(fake2, ["apply", "-u", "baseline", "--push", "--var", "prefix=FAIL", "-y",
                         "--report-dir", "/tmp/povpush-test"], None)
    finally:
        eng.render = orig
    assert rc == 2, rc
    assert fake2.pushed == [], "must not push when objects failed"
    print("OK - failed object prevents push")


def test_legacy_shared_folder_idempotent():
    """'Shared' maps to 'Prisma Access', so a re-run finds everything; and an 'already exists' on create is
    recorded as existing, not failed (the lookup can miss objects the tenant still has)."""
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    common = ["--report-dir", "/tmp/povpush-test", "-y"]
    fake = FakeTenant()
    for _ in range(2):
        rc = run(fake, ["apply", "-u", "baseline", "--folder", "Shared"] + common, None)
        assert rc in (0, None), rc
    assert {f for (p, f), v in fake.store.items() if v and "data-filtering" not in p} == {"Prisma Access"}
    assert sum(len(v) for (p, f), v in fake.store.items() if "data-filtering" not in p) == 7

    from povpush.auth import TokenProvider
    from povpush.clients import ScmClient
    from povpush.engine import Planned, Runner
    import povpush.auth as auth
    orig = auth.requests.Session
    auth.requests.Session = lambda: fake
    try:
        r = Runner(ScmClient(TokenProvider("a", "b", "1")), None, "Shared")   # lookups here see nothing
        r.total = 1
        r._apply_scm(Planned("baseline", "tag", "Demo-POV", {"name": "Demo-POV", "color": "Orange"}))
    finally:
        auth.requests.Session = orig
    assert r.results[-1].action == "exists", r.results[-1]
    print("OK - legacy 'Shared' folder: re-run idempotent, already-exists tolerated")


def test_tenant_prefix():
    from povpush.engine import tenant_prefix
    assert tenant_prefix("1100487137") == "POV137" and tenant_prefix(1795683) == "POV683"
    assert tenant_prefix(None) == "POV" and tenant_prefix("1") == "POV"
    print("OK - prefix POV + last 3 of the TSG ID")


def test_dlp_profiles():
    """DLP profiles are listed across pages; choosing one enables the masking + typing-guard rules."""
    import io
    import os
    from contextlib import redirect_stdout
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert run(fake, ["dlp-profiles"], None, product="browser") == 0
    out = buf.getvalue()
    assert "131 DLP data profile(s)" in out and "11995129" in out, out[:300]
    rc = run(fake, ["apply", "-u", "access-data", "-y", "--report-dir", "/tmp/povpush-test",
                    "--var", 'pab_dlp={"profileId": "11995007"}'], None, product="browser")
    assert rc in (0, None), rc
    rules = list(fake.pab["access-and-data"].values())
    assert len(rules) == 24, len(rules)   # + clipboard-DLP and transfer-upload-DLP rules (need a profile)
    masked = [r for r in rules if r["name"].startswith("PAB-Sensitive-Data-Masking")][0]
    assert masked["dlp"] == {"profileId": "11995007"}, masked.get("dlp")
    print("OK - DLP profiles listed (paged) and applied to Prisma Browser rules")


def test_adem_and_endpoint_dlp():
    """ADEM pushes its service + synthetic-test rules through SCM; Endpoint DLP creates rules via the DLP API,
    skips data-in-motion without a profile, cleans up, and prints the manual checklist."""
    import io
    import os
    from contextlib import redirect_stdout
    os.environ.update(SCM_TSG_ID="1100487137", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    common = ["--report-dir", "/tmp/povpush-test", "-y"]
    fake = FakeTenant()
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert run(fake, ["apply", "-u", "all", "--push"] + common, None, product="adem") in (0, None)
    out = buf.getvalue()
    names = {o["name"] for (p, f), v in fake.store.items() for o in v.values()}
    assert {"ADEM-Agent-Service-POV137", "ADEM-Network-Tests-POV137", "ADEM-No-Decrypt-POV137"} <= names, names
    assert "Manual steps in SCM" in out and "Enable Self-Serve notifications" in out
    assert fake.pushed and fake.pushed[-1]["folders"] == ["Mobile Users", "Remote Networks"]

    fake = FakeTenant()
    with redirect_stdout(io.StringIO()):
        assert run(fake, ["apply", "-u", "all", "--var", "edlp_data_profile=__omit__"] + common, None, product="edlp") in (0, None)
    assert not fake.__dict__.get("edlp"), "DLP set to none, no groups -> nothing to create"
    # default: the shared <suffix>-profile is created and the data-in-motion rules use its ID
    with redirect_stdout(io.StringIO()):
        assert run(fake, ["apply", "-u", "all"] + common, None, product="edlp") in (0, None)
    pid = [k for k, v in fake.dlp_made.items() if v["name"] == "POV137-profile"]
    assert pid and {p["name"] for p in fake.edlp.values()} >= {"EDLP-DIM-USB-POV137", "EDLP-DIM-Print-POV137"}
    assert all(pid[0] in json.dumps(p) for p in fake.edlp.values() if "DIM" in p["name"]), list(fake.edlp.values())[0]
    fake = FakeTenant()
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = run(fake, ["apply", "-u", "all", "--var", "edlp_data_profile=11995007", "--var", "edlp_block_all_usb=true",
                        "--var", 'edlp_usb_approved_groups=["IT-Admins"]'] + common, None, product="edlp")
    assert rc in (0, None), buf.getvalue()[-1500:]
    pols = {p["name"]: p for p in fake.edlp.values()}
    assert len(pols) == 5, list(pols)
    usb = pols["EDLP-DIM-USB-POV137"]
    assert usb["policyType"] == "DATA_IN_MOTION" and usb["peripheralType"] == "USB" and usb["action"] == "BLOCK"
    assert usb["dataProfileId"] == "11995007" and usb["endUserCoaching"]["templateName"] == "EDLP-Block-POV137"
    assert pols["EDLP-Allow-USB-Approved-POV137"]["userScope"] == {"type": "SELECTED", "userGroups": ["IT-Admins"]}
    assert "Push Policies" in buf.getvalue()
    with redirect_stdout(io.StringIO()):
        assert run(fake, ["inspect"], None, product="edlp") in (0, None)
        assert run(fake, ["cleanup", "-u", "all", "-y"], None, product="edlp") in (0, None)
    assert not fake.edlp
    print("OK - ADEM rules + checklist; Endpoint DLP create / skip / inspect / cleanup")


def test_every_allow_rule_scans_for_malware():
    """Best practice: no separate scanning rule - every rule that lets traffic through scans for malware."""
    from povpush.engine import build_plan, load_usecases, merged_variables, resolve_order
    for key in ("access", "adem", "browser"):
        prod = cli.PRODUCTS[key]
        cases = load_usecases(prod.packs_dir)
        order = resolve_order(["all"], cases)
        plan = build_plan(order, cases, merged_variables(order, cases, {}), allowed_kinds=set(prod.kinds))
        groups = {p.name: p.body for p in plan if p.kind == "profile_group"}
        for p in plan:
            b = p.body
            if p.kind == "security_rule" and b.get("action") == "allow":
                g = (b.get("profile_setting") or {}).get("group") or []
                assert g and groups.get(g[0], {}).get("virus_and_wildfire_analysis"), f"{key}: {b['name']} has no AV/WildFire"
            if p.kind == "pab_access_rule" and p.name.startswith("PAB-Scan-Off-Contrast"):
                assert (b.get("dataControls") or {}).get("maliciousFileProtection") == {"action": "disable"}, "contrast rule must switch scanning off"
                continue
            if p.kind == "pab_access_rule" and isinstance(b.get("dlp"), dict) and b["dlp"].get("profileId"):
                continue   # DLP-profile rules can't carry the scanning controls (tenant rejects the combination)
            if p.kind == "pab_access_rule" and set(b.get("applications") or {}) == {"nonWeb"}:
                continue   # RDP / SSH sessions: no web content to scan
            if p.kind == "pab_access_rule" and (b.get("access") or {}).get("action", "allow") not in ("block", "redirect"):
                dc = b.get("dataControls") or {}
                assert "maliciousFileProtection" in dc and "livePageScanning" in dc, f"{b['name']} does not scan"
            assert not p.name.startswith("PAB-Malware-Scanning"), "separate scanning rule should be gone"
    cases = load_usecases(cli.PRODUCTS["browser"].packs_dir)
    order = resolve_order(["all"], cases)
    plan = build_plan(order, cases, merged_variables(order, cases, {"pab_dlp": {"profileId": "11995052"}}),
                      allowed_kinds=set(cli.PRODUCTS["browser"].kinds))
    for p in plan:
        if p.kind == "pab_access_rule" and isinstance(p.body.get("dlp"), dict):
            assert "maliciousFileProtection" not in (p.body.get("dataControls") or {}), p.name
    print("OK - every allow rule (Prisma Access, ADEM, Prisma Browser) scans for malware, except the PB contrast rule"
          " and DLP-profile rules")


def test_suffix_naming_and_legacy_cleanup():
    """Names are <name>-<prefix>; Cleanup also removes items still named the old way (<prefix>-<name>)."""
    import os
    os.environ.update(SCM_TSG_ID="1100487137", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    common = ["--report-dir", "/tmp/povpush-test", "-y"]
    assert run(fake, ["apply", "-u", "baseline"] + common, None) in (0, None)
    names = {o["name"] for v in fake.store.values() for o in v.values()}
    assert "Demo-POV137" in names and "BP-Profile-Group-POV137" in names, names
    # an old-style item left from an earlier version
    tags = [k for k in fake.store if k[0].endswith("/tags")][0]
    lid = str(uuid.uuid4())
    fake.store[tags][lid] = {"id": lid, "name": "POV137-Demo", "folder": "Prisma Access"}
    assert run(fake, ["cleanup", "-u", "baseline", "-y"], None) in (0, None)
    left = {o["name"] for v in fake.store.values() for o in v.values()}
    assert not left, left
    print("OK - names end with the tenant suffix; cleanup also removes old prefix-style names")


def test_enhanced_logging_and_split_rules():
    """Block/warn rules log enhanced with screenshot evidence; clipboard and upload are split into a no-DLP rule and
    a DLP rule on different apps; a tenant that rejects screenshot evidence still gets the rule (enhanced logging)."""
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    common = ["--report-dir", "/tmp/povpush-test", "-y", "--var", 'pab_dlp={"profileId": "11995052"}']
    fake = FakeTenant()
    assert run(fake, ["apply", "-u", "access-data"] + common, None, product="browser") in (0, None)
    r = {x["name"]: x for x in fake.pab["access-and-data"].values()}
    for n in ("PAB-Block-Site-POV", "PAB-GenAI-Justify-POV", "PAB-Sensitive-Clipboard-POV", "PAB-Clipboard-DLP-POV",
              "PAB-Storage-Upload-Block-POV", "PAB-Transfer-Upload-DLP-POV", "PAB-Social-Login-Restrict-POV"):
        want = {"logLevel": "enhanced", "evidenceType": "screenshots"}
        if r[n].get("dlp"):
            want["dataSnippet"] = True          # DLP rules keep the matched snippet
        if "GenAI" in n:
            want["shouldLogGenAiPrompt"] = True  # GenAI rules also collect prompts
        assert r[n]["tracking"] == want, (n, r[n]["tracking"])
    assert r["PAB-Sensitive-Watermark-POV"]["tracking"]["logLevel"] == "on"
    assert "dlp" not in r["PAB-Sensitive-Clipboard-POV"] and r["PAB-Clipboard-DLP-POV"]["dlp"] == {"profileId": "11995052"}
    assert "dlp" not in r["PAB-Storage-Upload-Block-POV"] and r["PAB-Transfer-Upload-DLP-POV"]["dlp"]
    assert r["PAB-Storage-Upload-Block-POV"]["dataControls"]["fileProtection"]["fileUpload"]["fileTypeFilter"]
    apps = lambda n: r[n]["applications"]["saas"]["specific"]
    assert apps("PAB-Sensitive-Clipboard-POV") != apps("PAB-Clipboard-DLP-POV")
    assert apps("PAB-Storage-Upload-Block-POV") != apps("PAB-Transfer-Upload-DLP-POV")
    # a tenant that refuses genAIPrompt next to a DLP profile: retried without the control, prompt flag kept
    fg = FakeTenant(); fg.reject_genai_with_dlp = True
    assert run(fg, ["apply", "-u", "access-data"] + common, None, product="browser") in (0, None)
    tg = [x for x in fg.pab["access-and-data"].values() if x["name"] == "PAB-GenAI-Typing-Guard-POV"][0]
    assert "genAIPrompt" not in tg["dataControls"] and tg["tracking"]["shouldLogGenAiPrompt"] is True, tg
    fake = FakeTenant()
    fake.reject_evidence = True
    assert run(fake, ["apply", "-u", "access-data"] + common, None, product="browser") in (0, None)
    r = {x["name"]: x for x in fake.pab["access-and-data"].values()}
    assert r["PAB-Block-Site-POV"]["tracking"] == {"logLevel": "enhanced"}
    assert r["PAB-Clipboard-DLP-POV"]["tracking"] == {"logLevel": "enhanced", "dataSnippet": True}
    print("OK - enhanced logging + screenshot on block/warn rules (fallback if rejected); clipboard/upload split")


def test_update_path_like_real_tenant():
    """Overwrite (update) gets the same handling as create: unlicensed controls are left out, and a rule that
    still carries a DLP profile the pack dropped is recreated (PATCH would keep the profile and be rejected)."""
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    common = ["--report-dir", "/tmp/povpush-test", "-y"]
    fake = FakeTenant()
    assert run(fake, ["apply", "-u", "all"] + common, None, product="browser") in (0, None)
    acc = fake.pab["access-and-data"]
    clip = next(k for k, v in acc.items() if v["name"] == "PAB-Sensitive-Clipboard-POV")
    acc[clip]["dlp"] = {"profile": {"id": "11995052", "name": "Any-CCN"}}          # left from an older version
    acc[clip]["dataControls"].pop("maliciousFileProtection", None)
    rc = run(fake, ["apply", "-u", "all", "--update", "--var", 'pab_dlp={"profileId": "11995052"}'] + common, None,
             product="browser")
    assert rc in (0, None), rc
    r = {v["name"]: v for v in fake.pab["access-and-data"].values()}
    assert "dlp" not in r["PAB-Sensitive-Clipboard-POV"] and "maliciousFileProtection" in r["PAB-Sensitive-Clipboard-POV"]["dataControls"]
    dev = {v["name"]: v for v in fake.pab["security"].values()}["PAB-Sec-Device-APIs-POV"]
    assert "localNetworkAccessRestrictions" not in dev["controls"]
    print("OK - overwrite: unlicensed controls left out on update; stale DLP profile removed by recreating the rule")


def test_pab_rule_scopes_and_identity():
    """Users & groups picked per Prisma Browser rule become that rule's scope; the GUI identity lookup lists Prisma
    Browser's groups/users and infers the sign-in directory from the synced groups."""
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    picks = {"PAB-Block-Site-POV": {"userGroups": [{"id": "0UG01ALLCO", "name": "All Company"}],
                                    "users": [{"id": "0UR01ASAD", "name": "Asad Raza"}]}}
    rc = run(fake, ["apply", "-u", "access-data", "-y", "--report-dir", "/tmp/povpush-test",
                    "--var", "pab_rule_scopes=" + json.dumps(picks)], None, product="browser")
    assert rc in (0, None)
    r = {v["name"]: v for v in fake.pab["access-and-data"].values()}
    assert r["PAB-Block-Site-POV"]["scope"]["users"] == {"isAny": False, "userGroups": ["0UG01ALLCO"], "users": ["0UR01ASAD"]}
    assert r["PAB-Header-UserAgent-POV"]["scope"]["users"] == {"isAny": True}
    # one value for all rules; a rule's own pick wins, {any: true} exempts a rule
    from povpush.engine import apply_rule_scope
    v = {"pab_scope_default": {"userGroups": [{"id": "0UG01ALLCO", "name": "All Company"}], "users": []},
         "pab_rule_scopes": {"R2": {"users": [{"id": "0UR01ASAD", "name": "Asad"}]}, "R3": {"any": True}}}
    sc = lambda n: apply_rule_scope({"name": n, "scope": {"users": {"isAny": True}}}, v)["scope"]["users"]
    assert sc("R1") == {"isAny": False, "userGroups": ["0UG01ALLCO"], "users": []}
    assert sc("R2") == {"isAny": False, "userGroups": [], "users": ["0UR01ASAD"]}
    assert sc("R3") == {"isAny": True}
    import gui
    from unittest.mock import patch
    with patch("requests.Session.request", fake.request), patch("requests.Session.post", fake.post):
        d = gui.pab_identity({"creds": {"client_id": "a", "client_secret": "b", "tsg_id": "1"}})
    assert d["directory"] == "personalazure" and [g["name"] for g in d["groups"]] == ["All Company", "POV Pilot"]
    assert len(d["users"]) == 2345, len(d["users"])   # every page fetched
    assert d["users"][0]["name"] == "Asad Raza" and "Agent Proxy Group" in d["unsynced_groups"]
    assert d["auth_profiles"][0]["type"] == "Cloud Identity Engine"
    print("OK - per-rule users/groups become the Prisma Browser rule scope; sign-in directory inferred")


def test_browser_rule_order():
    """Prisma Browser puts new rules on top; the toolkit creates last-to-first so the rulebase ends up in pack
    order - specific rules first, the any-site catch-all last (otherwise it wins every access decision)."""
    import os
    from povpush.engine import build_plan, load_usecases, merged_variables, resolve_order
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    assert run(fake, ["apply", "-u", "all", "-y", "--report-dir", "/tmp/povpush-test"], None, product="browser") in (0, None)
    prod = cli.PRODUCTS["browser"]
    cases = load_usecases(prod.packs_dir)
    order = resolve_order(["all"], cases)
    plan = build_plan(order, cases, merged_variables(order, cases, {}), allowed_kinds=set(prod.kinds))
    for kind, ptype in (("pab_access_rule", "access-and-data"), ("pab_security_rule", "security"),
                        ("pab_customization_rule", "customization")):
        want = [p.name for p in plan if p.kind == kind]
        got = [r["name"] for r in fake.pab[ptype].values()]
        assert got == want, f"{ptype}: tenant order {got[:3]}... != pack order {want[:3]}..."
    acc = [r["name"] for r in fake.pab["access-and-data"].values()]
    assert acc[-1].startswith("PAB-Social-Login-Restrict") and acc.index("PAB-Block-Site-POV") < acc.index(acc[-1])
    print("OK - Prisma Browser rules land in pack order (catch-all last) despite insert-at-top")


if __name__ == "__main__":
    test_end_to_end()
    test_browser()
    test_only_selection()
    test_legacy_shared_folder_idempotent()
    test_tenant_prefix()
    test_dlp_profiles()
    test_adem_and_endpoint_dlp()
    test_every_allow_rule_scans_for_malware()
    test_browser_rule_order()
    test_suffix_naming_and_legacy_cleanup()
    test_enhanced_logging_and_split_rules()
    test_update_path_like_real_tenant()
    test_pab_rule_scopes_and_identity()
    test_tsg_from_client_id()
    test_failure_blocks_push()


def test_wipe_tenant():
    """Deleting a saved tenant wipes its credentials, saved values, reports, logs, exports and job logs only."""
    import tempfile
    from pathlib import Path
    import gui
    tmp = Path(tempfile.mkdtemp())
    (tmp / "runs").mkdir(); (tmp / "exports").mkdir()
    old_root, old_work, old_state = gui.ROOT, gui.WORK, gui.STATE
    gui.ROOT, gui.WORK, gui.STATE = tmp, tmp, gui.GuiState(tmp / "data" / "gui-state.json")
    try:
        for n, tsg in (("acme-pov", "1111111111"), ("other", "2222222222")):
            gui.STATE.save_tenant({"name": n, "client_id": f"svc@{tsg}.iam.panserviceaccount.com", "client_secret": "s3cret"})
            gui.STATE.set_overrides(n, "browser", {"home_url": "x"})
        (tmp / "runs" / "acme-pov-browser-20261128-1.md").write_text("report")
        (tmp / "runs" / "gui-20261128-browser-apply.log").write_text("Tenant : acme-pov   TSG 1111111111")
        (tmp / "runs" / "gui-20261128-access-apply.log").write_text("Tenant : other   TSG 2222222222")
        (tmp / "exports" / "acme-pov-browser-policy.xlsx").write_bytes(b"PK")
        (tmp / "exports" / "other-browser-policy.xlsx").write_bytes(b"PK")
        gui.JOBS.update({"j1": {"log": "TSG 1111111111 ..."}, "j2": {"log": "TSG 2222222222"}})
        r = gui.wipe_tenant("acme-pov")
        assert r == {"files": 3, "jobs": 1}, r
        left = sorted(p.name for p in (tmp / "runs").glob("*")) + sorted(p.name for p in (tmp / "exports").glob("*"))
        assert left == ["gui-20261128-access-apply.log", "other-browser-policy.xlsx"], left
        st = gui.STATE.load()
        assert list(st["tenants"]) == ["other"] and list(st["overrides"]) == ["other"]
        raw = (tmp / "data" / "gui-state.json").read_text()
        assert "1111111111" not in raw and "acme-pov" not in raw
        assert "j1" not in gui.JOBS and "j2" in gui.JOBS
        try:
            gui.wipe_tenant("acme-pov"); raise AssertionError("second delete should fail")
        except ValueError:
            pass
    finally:
        gui.ROOT, gui.WORK, gui.STATE = old_root, old_work, old_state
        gui.JOBS.pop("j2", None)
    print("OK - tenant wipe")


def test_gui_http_hardening():
    """Security headers, cross-site POST refused, JSON required, body size limit, download containment."""
    import threading
    import urllib.request
    import urllib.error
    from http.server import ThreadingHTTPServer
    import tempfile
    from pathlib import Path
    import gui
    from povpush import webauth
    old, old_auth = gui.REQUIRE_AUTH, gui.AUTH
    gui.REQUIRE_AUTH, gui.AUTH = False, webauth.AuthStore(Path(tempfile.mkdtemp()))   # no account: local mode
    srv = ThreadingHTTPServer(("127.0.0.1", 0), gui.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def call(path, data=None, headers=None):
        req = urllib.request.Request(base + path, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers)
    try:
        code, h = call("/healthz")
        assert code == 200 and h["X-Frame-Options"] == "DENY" and h["X-Content-Type-Options"] == "nosniff"
        assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
        js = {"Content-Type": "application/json"}
        assert call("/api/overrides", b"{}", js | {"Origin": "https://evil.example"})[0] == 403
        assert call("/api/overrides", b"{}", {"Content-Type": "text/plain"})[0] == 415
        assert call("/api/overrides", b"{}", js | {"Origin": base})[0] == 400      # same origin: reaches the handler
        # a same-site form post sent as "Origin: null" (older referrer policy) is judged by its Referer
        assert call("/api/overrides", b"{}", js | {"Origin": "null", "Referer": base + "/login"})[0] == 400
        assert call("/api/overrides", b"{}", js | {"Origin": "null"})[0] == 403
        assert call("/login", b"username=a&password=b", {"Origin": base, "Content-Type": "application/x-www-form-urlencoded"})[0] != 403
        assert call("/api/overrides", b"{}", js | {"Content-Length": str(10 ** 8)})[0] in (413, 400)
        assert call("/api/file?path=/etc/passwd")[0] == 403
        assert call("/api/file?path=" + str(gui.ROOT / "runs") + "2/x.md")[0] == 403
    finally:
        srv.shutdown()
        gui.REQUIRE_AUTH, gui.AUTH = old, old_auth
    print("OK - GUI HTTP hardening")


def test_update_check():
    """Newer version + what changed from CHANGELOG.md; private repo without a token gives a clear message."""
    from povpush import updates

    class R:
        def __init__(self, code, text=""):
            self.status_code, self.text = code, text
    log = "# Changelog\n\n## 2.3.0 (2026-12-01)\n- New thing\n- Fix\n\n## 2.2.0 (2026-11-30)\n- Older\n\n## 2.1.0\n- Current\n"
    orig = updates._get
    try:
        updates._get = lambda path, repo, token: R(200, log)
        u = updates.check("2.1.0", force=True)
        assert u["newer"] and u["latest"] == "2.3.0" and [v["version"] for v in u["changes"]] == ["2.3.0", "2.2.0"]
        assert u["changes"][0]["changes"] == ["New thing", "Fix"] and "docker compose pull" in " ".join(u["how_to"]["image"])
        assert not updates.check("2.3.0", force=True)["newer"]
        updates._get = lambda path, repo, token: R(404)
        u = updates.check("2.1.0", force=True)
        assert "POV_UPDATE_TOKEN" in u["error"] and not u.get("newer")
    finally:
        updates._get = orig
        updates._cache.update(at=0.0, data=None)
    print("OK - update check")


def test_run_history():
    """Earlier runs for a tenant/product are read from the job logs, newest first, with counts and status."""
    import tempfile
    from pathlib import Path
    import gui
    tmp = Path(tempfile.mkdtemp()); (tmp / "runs").mkdir()
    old_root, old_work, old_state = gui.ROOT, gui.WORK, gui.STATE
    gui.ROOT, gui.WORK, gui.STATE = tmp, tmp, gui.GuiState(tmp / "data" / "gui-state.json")
    try:
        gui.STATE.save_tenant({"name": "acme", "client_id": "svc@1111111111.iam.panserviceaccount.com", "client_secret": "s"})
        (tmp / "runs" / "gui-20261129-101500-browser-apply.log").write_text(
            "$ prisma_browser.py apply -u access-data,signin -y\n Tenant    : acme   TSG 1111111111\n"
            "  [+] (1/3) Access & Data rule: A - created\n  [!] (2/3) Access & Data rule: B - FAILED\n"
            "  [=] (3/3) Sign-in rule: C - already on the tenant\n Deploy : draft not published (failures)\n[exit 2]\n")
        (tmp / "runs" / "gui-20261130-090000-browser-apply.log").write_text(" Tenant    : other   TSG 2222222222\n[exit 0]\n")
        h = gui.run_history("acme", "browser")
        assert len(h) == 1 and h[0]["status"] == "partial" and h[0]["when"] == "2026-11-29 10:15", h
        assert h[0]["counts"] == {"created": 1, "kept": 1, "failed": 1} and h[0]["packs"] == ["access-data", "signin"]
        assert gui.run_history("acme", "access") == []
    finally:
        gui.ROOT, gui.WORK, gui.STATE = old_root, old_work, old_state
    print("OK - run history")


def test_demo_results_docx():
    import io, zipfile
    from povpush.export import demo_results_docx
    data = demo_results_docx("POV test results - T", "T", [{"title": "Pack", "items": ["Run `netsh x` **wait 60 s**"]}],
                             [{"title": "Prisma Browser tests", "columns": ["What", "How", "Behavior (Prisma Browser)", "Behavior (Prisma Extension)"],
                               "rows": [{"section": "Zero Trust"}, {"cells": ["Posture", "Turn <off> & wait", "Blocked", "Sent to Prisma Browser"], "diff": [3]},
                                        {"cells": ["Brand", "Open", "Logo", "Not applicable"], "diff": [3]}]}])
    z = zipfile.ZipFile(io.BytesIO(data))
    doc = z.read("word/document.xml").decode()
    assert "w14:checkbox" in doc and "Turn &lt;off&gt; &amp; wait" in doc and "Consolas" in doc
    assert doc.count("Prisma Browser Extension:") == 1 and "Sign-off" in doc


def test_selection_objects_follow_rules():
    from types import SimpleNamespace as N
    import gui
    plan = [N(name="obj", kind="pab_private_app", usecase="a", body={}), N(name="r1", kind="pab_access_rule", usecase="a",
            body={"applications": "@app:obj"}), N(name="unused", kind="pab_device_group", usecase="a", body={})]
    sel = gui.selection(plan, [])
    assert sel["r1"] == "on" and sel["unused"] == "off", sel


def test_browser_demo_rules_exist():
    # every Prisma Browser test names rules that exist in its pack, so the demo script follows the rule ticks
    import glob, yaml
    for f in glob.glob("packs/prisma-browser/*.yaml"):
        d = yaml.safe_load(open(f))
        names = {o["body"]["name"] for o in d.get("objects") or [] if "kind" in o}
        for row in d.get("demo") or []:
            for r in row.get("rules") or []:
                assert r in names, (f, row["show"], r)



def test_browser_partial_cleanup_removes_unused_objects():
    # GUI cleanup with some rules unticked: picked rules go with the objects only they use; objects that an
    # unticked rule still needs (posture device groups) and the DLP data profile stay
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    common = ["--report-dir", "/tmp/povpush-test", "-y"]
    assert run(fake, ["apply", "-u", "all"] + common, None, product="browser") in (0, None)
    keep = {"PAB-SignIn-Posture-OK-POV", "PAB-SignIn-Posture-Fail-POV"}
    picks = [r["name"] for t in ("sign-in", "access-and-data", "browser-security", "customization")
             for r in fake.pab.get(t, {}).values() if r["name"] not in keep]
    argv = ["cleanup", "-u", "all", "-y"] + [x for n in picks for x in ("--only", n)]
    assert run(fake, argv, None, product="browser") in (0, None)
    assert not fake.pab.get("_apps_private") and not fake.pab.get("_apps_non-web"), "private / RDP / SSH apps left"
    assert len(fake.pab.get("_dgs", {})) == 2, "device groups still used by the posture sign-in rules must stay"
    assert {r["name"] for r in fake.pab["sign-in"].values()} == keep
    assert fake.dlp_made, "DLP data profile kept"


def test_browser_push_is_delta():
    # a second push with the same Variables changes nothing and publishes nothing; changing one Variable updates
    # only the rules that use it
    import os
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    common = ["--report-dir", "/tmp/povpush-test", "-y"]
    assert run(fake, ["apply", "-u", "all"] + common, None, product="browser") in (0, None)
    n = len(fake.calls)
    assert run(fake, ["apply", "-u", "all"] + common, None, product="browser") in (0, None)
    writes = [c for c in fake.calls[n:] if c[0] in ("POST", "PATCH", "PUT", "DELETE") and "/seb-api/" in c[1]]
    assert not writes, writes
    n = len(fake.calls)
    argv = ["apply", "-u", "all", "--var", "blocked_site_urls=[example.com]"] + common
    assert run(fake, argv, None, product="browser") in (0, None)
    patched = [c[1] for c in fake.calls[n:] if c[0] == "PATCH" and "/rules/" in c[1]]
    rules = {k: r["name"] for k, r in fake.pab["access-and-data"].items()}
    assert [rules.get(p.rsplit("/", 1)[1]) for p in patched] == ["PAB-Block-Site-POV"], patched


def test_browser_preview_lists_changes():
    # Push opens with a preview: what is new, what changed (and how), what is unchanged - and the preview writes nothing
    import os, io, json, contextlib
    os.environ.update(SCM_TSG_ID="1", SCM_CLIENT_ID="a", SCM_CLIENT_SECRET="b")
    fake = FakeTenant()
    common = ["--report-dir", "/tmp/povpush-test", "-y"]

    def preview(extra=()):
        n = len(fake.calls)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            assert run(fake, ["apply", "-u", "all", "--dry-run", *extra] + common, None, product="browser") in (0, None)
        assert not [c for c in fake.calls[n:] if c[0] != "GET" and "/seb-api/" in c[1]], "preview must not write"
        line = [l for l in buf.getvalue().splitlines() if l.startswith("PREVIEW-JSON: ")][-1]
        return {r["name"]: r for r in json.loads(line[len("PREVIEW-JSON: "):])}

    scope = ["--var", 'pab_scope_default={"userGroups": [{"id": "0UG1", "name": "Everyone"}], "users": []}']
    first = preview(scope)
    assert {r["action"] for r in first.values()} == {"would-create"}
    assert run(fake, ["apply", "-u", "all", *scope] + common, None, product="browser") in (0, None)
    again = preview(scope)
    assert {r["action"] for r in again.values()} == {"exists"}, {n: r["detail"] for n, r in again.items() if r["action"] != "exists"}
    p = preview(scope + ["--var", "blocked_site_urls=[example.com]"])
    changed = {n: r for n, r in p.items() if r["action"] != "exists"}
    assert list(changed) == ["PAB-Block-Site-POV"], changed
    assert "+ example.com" in changed["PAB-Block-Site-POV"]["detail"] and "- example.org" in changed["PAB-Block-Site-POV"]["detail"]


def test_changelog_labels_and_whats_new(tmp_path):
    from povpush import updates
    text = """# Changelog

## 2.27.0 (2026-12-10)
- **New feature:** Automatic updates
- **Bug fix:** Preview showed unchanged rules as changed
- **Improvement:** Clearer demo steps

## 2.26.8 (2026-12-09)
- Old unlabelled change
"""
    v = updates.parse_changelog(text)
    assert [i["label"] for i in v[0]["items"]] == ["New feature", "Bug fix", "Improvement"]
    assert v[0]["changes"][0] == "Automatic updates" and v[1]["items"][0] == {"label": "", "text": "Old unlabelled change"}
    f = tmp_path / "CHANGELOG.md"; f.write_text(text)
    assert [x["version"] for x in updates.local_changes("2.27.0", "2.26.8", f)] == ["2.27.0"]
    assert [x["version"] for x in updates.local_changes("2.27.0", "2.26.0", f)] == ["2.27.0", "2.26.8"]


def test_self_update_stage_and_launcher(tmp_path, monkeypatch):
    # an update is downloaded into the data volume, checked, and the launcher starts it; a different requirements.txt
    # or a broken download is never installed
    import io, re, subprocess, sys, tarfile
    from pathlib import Path
    from povpush import updates
    repo = Path(__file__).resolve().parent.parent

    def tarball(version, req_extra=""):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for f in repo.rglob("*"):
                rel = f.relative_to(repo)
                if f.is_dir() or rel.parts[0] in (".git", "runs", "exports", "data", "config", "__pycache__") \
                        or "__pycache__" in rel.parts:
                    continue
                data = f.read_bytes()
                if rel.as_posix() == "povpush/__init__.py":
                    data = re.sub(rb'__version__ = "[^"]+"', f'__version__ = "{version}"'.encode(), data)
                if rel.as_posix() == "requirements.txt":
                    data += req_extra.encode()
                ti = tarfile.TarInfo("s-asadraza-prisma-pov-runner-abc123/" + rel.as_posix())
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        return buf.getvalue()

    class R:
        def __init__(self, body): self.status_code, self.content = 200, body
    req_now = (repo / "requirements.txt").read_text()
    apps = tmp_path / "app"
    monkeypatch.setattr(updates.requests, "get", lambda *a, **k: R(tarball("9.9.9", "newpkg\n")))
    assert "other Python packages" in updates.stage("9.9.9", "x/y", "", apps, req_now)
    monkeypatch.setattr(updates.requests, "get", lambda *a, **k: R(tarball("9.9.8")))
    assert "does not match" in updates.stage("9.9.9", "x/y", "", apps, req_now)
    monkeypatch.setattr(updates.requests, "get", lambda *a, **k: R(tarball("9.9.9")))
    assert updates.stage("9.9.9", "x/y", "", apps, req_now) == ""
    assert (apps / "v9.9.9" / "gui.py").is_file() and not (apps / "v9.9.9" / "tests").exists()
    # the launcher picks it (newer than the image, same requirements), unless it failed before
    out = subprocess.run([sys.executable, "-c", "import launcher; print(launcher.pick())"], cwd=repo,
                         env={**__import__("os").environ, "POV_DATA": str(tmp_path)}, capture_output=True, text=True)
    assert out.stdout.strip().endswith("v9.9.9"), out
    (apps / "bad.json").write_text('["v9.9.9"]')
    out = subprocess.run([sys.executable, "-c", "import launcher; print(launcher.pick())"], cwd=repo,
                         env={**__import__("os").environ, "POV_DATA": str(tmp_path)}, capture_output=True, text=True)
    assert out.stdout.strip() == str(repo), out


def test_auto_update_local_time_and_catch_up(tmp_path, monkeypatch):
    """03:00 is local time (the browser's zone, or POV_UPDATE_TZ); an update found right after start installs at
    once; a version that failed to start is never installed again."""
    from datetime import timezone
    from povpush import updates
    monkeypatch.delenv("TZ", raising=False)
    monkeypatch.delenv("POV_UPDATE_TZ", raising=False)
    monkeypatch.setenv("POV_AUTO_UPDATE", "on")
    monkeypatch.setenv("POV_UPDATE_CHECK", "1")
    monkeypatch.setenv("POV_IMAGE_ROOT", str(tmp_path))
    monkeypatch.setattr(updates, "TZ_FILE", tmp_path / "client-tz.json")
    monkeypatch.setattr(updates, "CLIENT_TZ", {"name": "", "offset": None})
    monkeypatch.setattr(updates, "account_tz", lambda: "")
    assert updates.local_now()[1] == "UTC"
    updates.set_client_tz("Asia/Qatar", 180)
    now, label = updates.local_now()
    assert label == "Asia/Qatar" and now.utcoffset().total_seconds() == 3 * 3600
    assert "local time (Asia/Qatar)" in updates.auto_update()["when"]
    assert '"Asia/Qatar"' in (tmp_path / "client-tz.json").read_text()       # survives a restart
    updates.CLIENT_TZ.update(name="", offset=None)
    updates._load_client_tz()
    assert updates.CLIENT_TZ["name"] == "Asia/Qatar"
    updates.CLIENT_TZ.update(name="Not/AZone", offset=330)                   # unknown name: use the offset
    assert updates.local_now()[1] == "UTC+05:30"
    monkeypatch.setenv("POV_UPDATE_TZ", "Europe/London")                     # explicit setting wins
    assert updates.local_now()[1] == "Europe/London"
    updates.set_client_tz("bad zone;rm", "x")                                # junk is ignored
    assert updates.CLIENT_TZ["name"] == "Not/AZone"
    monkeypatch.delenv("POV_UPDATE_TZ")
    monkeypatch.setattr(updates, "account_tz", lambda: "Asia/Karachi")      # chosen at registration: beats the browser
    assert updates.local_now()[1] == "Asia/Karachi"
    monkeypatch.setattr(updates, "account_tz", lambda: "UTC")               # UTC chosen on purpose
    assert updates.local_now()[1] == "UTC"
    monkeypatch.setattr(updates, "account_tz", lambda: "")

    # catch-up: off for months, an update is found in the startup window -> restart straight away (when idle)
    monkeypatch.setenv("POV_AUTO_UPDATE", "on")
    monkeypatch.setenv("POV_IMAGE_ROOT", str(tmp_path))
    monkeypatch.setattr(updates, "STATE", {"staged": "", "error": "", "install_now": False})
    monkeypatch.setattr(updates, "check", lambda cur: {"newer": True, "latest": "9.9.9", "repo": "x/y"})
    monkeypatch.setattr(updates, "stage", lambda *a: "")
    hit = []
    updates.auto_loop("2.27.0", tmp_path, tmp_path, lambda: False, lambda: hit.append(1))
    assert hit and updates.STATE["staged"] == "9.9.9"

    # a version that failed to start before is not staged again (no restart loop)
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "bad.json").write_text('["v9.9.9"]')
    updates.STATE.update(staged="", error="")
    calls = []
    monkeypatch.setattr(updates.WAKE, "wait", lambda s: calls.append(s) or (_ for _ in ()).throw(SystemExit))
    try:
        updates.auto_loop("2.27.0", tmp_path, tmp_path, lambda: False, lambda: hit.append(2))
    except SystemExit:
        pass
    assert updates.STATE["staged"] == "" and "did not start" in updates.STATE["error"] and 2 not in hit


def test_update_check_wakes_downloader(monkeypatch):
    """A check that finds a newer version starts the download at once (no waiting for the hourly round)."""
    from povpush import updates

    class R:
        status_code = 200
        text = "# Changelog\n\n## 9.9.9 (2026-12-09)\n- **Improvement:** x\n\n## 2.27.0 (2026-12-09)\n- y\n"
    monkeypatch.setattr(updates, "_get", lambda *a: R())
    monkeypatch.setattr(updates, "STATE", {"staged": "", "error": "", "install_now": False})
    updates.WAKE.clear()
    d = updates.check("2.27.0", force=True)
    assert d["newer"] and d["latest"] == "9.9.9" and updates.WAKE.is_set()
    updates.WAKE.clear()
    updates.STATE["staged"] = "9.9.9"
    updates.check("2.27.0", force=True)
    assert not updates.WAKE.is_set()               # already downloaded: nothing to wake


def test_corp_email_domains_merged():
    """One variable for both login rules; an old pab_login_allowed_domains override still applies."""
    from povpush import engine
    cases = engine.load_usecases(cli.PRODUCTS["browser"].packs_dir)
    order = engine.resolve_order(["all"], cases)
    v = engine.merged_variables(order, cases, {}, 1100487137)
    assert v["pab_corp_email_domains"] == ["cie"] and "pab_login_allowed_domains" not in v
    plan = engine.build_plan(order, cases, v)
    doms = {p.name.rsplit("-", 1)[0]: p.body["loginControls"]["formLogin"].get("domains")
            for p in plan if "loginControls" in p.body and "formLogin" in p.body["loginControls"]}
    assert doms["PAB-Login-Corp-Accounts"] == ["cie"] and doms["PAB-Sensitive-Corp-Login-Only"] == ["cie"]
    v = engine.merged_variables(order, cases, {"pab_login_allowed_domains": ["@acme.com"]}, 1100487137)
    assert v["pab_corp_email_domains"] == ["@acme.com"]
    v = engine.merged_variables(order, cases, {"pab_corp_email_domains": []}, 1100487137)
    assert not [p for p in engine.build_plan(order, cases, v) if "Corp" in p.name]
