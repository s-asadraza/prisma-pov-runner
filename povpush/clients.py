"""Thin REST clients for the SCM configuration API and the Prisma Browser management API."""

from __future__ import annotations

import time
from typing import Any

import requests

from .auth import TokenProvider

SCM_BASE = "https://api.strata.paloaltonetworks.com"
PAB_BASE = "https://api.sase.paloaltonetworks.com/seb-api/v1"
DLP_BASE = "https://api.dlp.paloaltonetworks.com"

# kind -> (endpoint path, is_rule)
SCM_KINDS: dict[str, tuple[str, bool]] = {
    "tag": ("/config/objects/v1/tags", False),
    "address": ("/config/objects/v1/addresses", False),
    "address_group": ("/config/objects/v1/address-groups", False),
    "application_group": ("/config/objects/v1/application-groups", False),
    "application_filter": ("/config/objects/v1/application-filters", False),
    "hip_object": ("/config/objects/v1/hip-objects", False),
    "hip_profile": ("/config/objects/v1/hip-profiles", False),
    "url_category": ("/config/security/v1/url-categories", False),
    "anti_spyware_profile": ("/config/security/v1/anti-spyware-profiles", False),
    "vulnerability_profile": ("/config/security/v1/vulnerability-protection-profiles", False),
    "wildfire_av_profile": ("/config/security/v1/wildfire-anti-virus-profiles", False),
    "url_access_profile": ("/config/security/v1/url-access-profiles", False),
    "file_blocking_profile": ("/config/security/v1/file-blocking-profiles", False),
    "dns_security_profile": ("/config/security/v1/dns-security-profiles", False),
    "decryption_profile": ("/config/security/v1/decryption-profiles", False),
    "data_filtering_profile": ("/config/security/v1/data-filtering-profiles", False),
    "profile_group": ("/config/security/v1/profile-groups", False),
    "security_rule": ("/config/security/v1/security-rules", True),
    "decryption_rule": ("/config/security/v1/decryption-rules", True),
}

# kind -> Prisma Browser policy type path segment
PAB_KINDS: dict[str, str] = {
    "pab_signin_rule": "sign-in",
    "pab_access_rule": "access-and-data",
    "pab_security_rule": "security",
    "pab_customization_rule": "customization",
}
# Prisma Browser application objects rules can target via "@app:<name>": kind -> API application type
PAB_APP_KIND = "pab_custom_app"
PAB_APP_KINDS: dict[str, str] = {"pab_custom_app": "custom", "pab_private_app": "private", "pab_nonweb_app": "non-web"}
# Enterprise DLP data profile used by the Prisma Browser DLP rules (rules reference it as "@dlp:<name>")
DLP_PROFILE_KIND = "dlp_data_profile"
# Prisma Browser device group (device posture); rules reference it as "@devicegroup:<name>" in device_groups
PAB_DEVICE_GROUP_KIND = "pab_device_group"
ALL_PAB_KINDS = set(PAB_KINDS) | set(PAB_APP_KINDS) | {DLP_PROFILE_KIND, PAB_DEVICE_GROUP_KIND}

# Deletion order for cleanup (rules first, tags last)
CLEANUP_ORDER = [
    "edlp_policy", "pab_signin_rule", "pab_access_rule", "pab_security_rule", "pab_customization_rule", "pab_custom_app",
    "pab_private_app", "pab_nonweb_app", "pab_device_group",
    "security_rule", "decryption_rule",
    "profile_group",
    "url_access_profile", "anti_spyware_profile", "vulnerability_profile", "wildfire_av_profile",
    "file_blocking_profile", "dns_security_profile", "decryption_profile", "data_filtering_profile",
    "hip_profile", "hip_object",
    "url_category", "application_group", "application_filter", "address_group", "address",
    "tag",
 "dlp_data_profile",
]


class ApiError(RuntimeError):
    def __init__(self, status: int, message: str, payload: Any = None):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.payload = payload


def _error_text(resp: requests.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return resp.text[:800]
    errs = body.get("_errors") if isinstance(body, dict) else None
    if errs:
        parts = []
        for e in errs:
            msg = e.get("message", "")
            det = e.get("details")
            parts.append(f"{e.get('code', '')} {msg} {det if det else ''}".strip())
        return " | ".join(parts)
    return str(body)[:800]


class _Rest:
    def __init__(self, tokens: TokenProvider, base: str, session: requests.Session | None = None,
                 verbose: bool = False):
        self.tokens = tokens
        self.base = base.rstrip("/")
        self.session = session or tokens.session
        self.verbose = verbose

    def request(self, method: str, path: str, *, params=None, json=None, headers=None,
                ok=(200, 201, 202, 204)) -> Any:
        url = f"{self.base}{path}"
        attempt = 0
        while True:
            attempt += 1
            hdrs = {"Authorization": f"Bearer {self.tokens.token()}", "Accept": "application/json"}
            if json is not None:
                hdrs["Content-Type"] = "application/json"
            if headers:
                hdrs.update(headers)
            if self.verbose:
                print(f"    > {method} {url} {params or ''}")
            try:
                resp = self.session.request(method, url, params=params, json=json, headers=hdrs, timeout=60)
            except (requests.ConnectionError, requests.Timeout) as e:
                # network hiccup: retry reads; a write may already have been applied, so it is not repeated
                if method == "GET" and attempt <= 3:
                    time.sleep(min(2 ** attempt, 10))
                    continue
                raise ApiError(0, f"{method} {url} failed: {type(e).__name__}: {str(e)[:200]}") from e
            if resp.status_code == 401 and attempt == 1:
                self.tokens.token(force=True)
                continue
            if resp.status_code in (429, 502, 503, 504) and attempt <= 5:
                wait = float(min(2 ** attempt, 30))
                try:                        # Retry-After is seconds or an HTTP date; cap it either way
                    wait = min(float(resp.headers.get("Retry-After", wait)), 60.0)
                except ValueError:
                    pass
                time.sleep(wait)
                continue
            if resp.status_code not in ok:
                raise ApiError(resp.status_code, _error_text(resp), payload=resp.text)
            if resp.status_code == 204 or not resp.content:
                return {}
            try:
                return resp.json()
            except ValueError:
                return {"raw": resp.text}


class ScmClient(_Rest):
    def __init__(self, tokens: TokenProvider, base: str = SCM_BASE, **kw):
        super().__init__(tokens, base, **kw)

    @staticmethod
    def _scope(folder: str, kind: str, position: str) -> dict:
        params = {"folder": folder}
        if SCM_KINDS[kind][1]:
            params["position"] = position
        return params

    def find(self, kind: str, name: str, folder: str, position: str = "pre") -> dict | None:
        path = SCM_KINDS[kind][0]
        params = self._scope(folder, kind, position) | {"name": name}
        try:
            data = self.request("GET", path, params=params)
        except ApiError as e:
            if e.status == 404:
                return None
            raise
        items = data.get("data", []) if isinstance(data, dict) else []
        for item in items:
            if item.get("name") == name:
                return item
        return None

    def create(self, kind: str, body: dict, folder: str, position: str = "pre") -> dict:
        path = SCM_KINDS[kind][0]
        params = {"position": position} if SCM_KINDS[kind][1] else None
        return self.request("POST", path, params=params, json=body | {"folder": folder})

    def update(self, kind: str, obj_id: str, body: dict, position: str = "pre") -> dict:
        path = SCM_KINDS[kind][0]
        params = {"position": position} if SCM_KINDS[kind][1] else None
        return self.request("PUT", f"{path}/{obj_id}", params=params, json=body)

    def delete(self, kind: str, obj_id: str) -> None:
        self.request("DELETE", f"{SCM_KINDS[kind][0]}/{obj_id}")

    def move_rule(self, kind: str, obj_id: str, destination: str = "top", rulebase: str = "pre",
                  destination_rule: str | None = None) -> None:
        body = {"destination": destination, "rulebase": rulebase}
        if destination_rule:
            body["destination_rule"] = destination_rule
        self.request("POST", f"{SCM_KINDS[kind][0]}/{obj_id}:move", json=body)

    def list_folders(self) -> list[dict]:
        return self.request("GET", "/config/setup/v1/folders").get("data", [])

    def push(self, folders: list[str], description: str) -> str:
        data = self.request("POST", "/config/operations/v1/config-versions/candidate:push",
                            json={"folders": folders, "description": description})
        return str(data.get("job_id") or data.get("id") or "")

    def job(self, job_id: str) -> dict:
        data = self.request("GET", f"/config/operations/v1/jobs/{job_id}")
        items = data.get("data") if isinstance(data, dict) else None
        return items[0] if items else data

    def wait_for_job(self, job_id: str, timeout: int = 1200, interval: int = 15) -> dict:
        deadline = time.time() + timeout
        while True:
            j = self.job(job_id)
            status = str(j.get("status_str", "")).upper()
            result = str(j.get("result_str", "")).upper()
            pct = j.get("percent")
            print(f"    [{time.strftime('%H:%M:%S')}] push job {job_id}: {status or '?'}"
                  + (f" {pct}%" if pct not in (None, "") else "")
                  + (f", result {result}" if result and result != "PEND" else "")
                  + (f" - {j.get('details', '')[:120]}" if isinstance(j.get('details'), str) and j.get('details') else ""))
            if status == "FIN" or result in ("OK", "FAIL"):
                return j
            if time.time() > deadline:
                raise TimeoutError(f"Push job {job_id} still running after {timeout}s - check SCM UI")
            time.sleep(interval)


class PabClient(_Rest):
    """Prisma Browser management API. Writes go to a per-tenant draft that must be published."""

    def __init__(self, tokens: TokenProvider, base: str = PAB_BASE, **kw):
        super().__init__(tokens, base, **kw)
        self._rules: dict[str, dict[str, dict]] = {}     # rulebase kind -> {rule name: item}, filled on first find
        self._dgs: list[dict] | None = None              # device groups, filled on first lookup

    @staticmethod
    def _walk_named(obj: Any):
        if isinstance(obj, dict):
            if "name" in obj and "id" in obj:
                yield obj
            for v in obj.values():
                yield from PabClient._walk_named(v)
        elif isinstance(obj, list):
            for v in obj:
                yield from PabClient._walk_named(v)

    def find(self, kind: str, name: str) -> dict | None:
        """A rule by exact name. The rulebase is listed once per run and then kept up to date by this client's
        own create / delete calls, instead of paging the whole rulebase for every item."""
        if kind not in self._rules:
            self._rules[kind] = {i["name"]: i for i in self._list_rules(kind)}
        return self._rules[kind].get(name)

    def _list_rules(self, kind: str) -> list[dict]:
        ptype = PAB_KINDS[kind]
        out: list[dict] = []
        seen: set = set()
        cursor = None
        for _ in range(50):
            params = {"limit": 100}
            if cursor:
                params["cursor"] = cursor
            data = self.request("GET", f"/policy/{ptype}", params=params)
            for item in self._walk_named(data):
                if str(item.get("type", "rule")).lower() != "section" and item.get("id") not in seen:
                    seen.add(item.get("id"))
                    out.append(item)
            cursor = None
            if isinstance(data, dict):
                cursor = (data.get("nextCursor") or data.get("next_cursor")
                          or (data.get("pagination") or {}).get("nextCursor")
                          or ((data.get("pageInfo") or {}).get("cursor") if (data.get("pageInfo") or {}).get("hasNextPage") else None))
            if not cursor:
                return out
        return out

    def create(self, kind: str, body: dict) -> dict:
        made = self.request("POST", f"/policy/{PAB_KINDS[kind]}/rules", json=body)
        if kind in self._rules and (made or {}).get("id"):
            self._rules[kind][body.get("name", "")] = {"id": made["id"], "name": body.get("name", "")}
        return made

    # ---- sections and positions
    def policy_items(self, kind: str) -> list[dict]:
        """Rules and sections of a rulebase, in evaluation order (items carry type Rule / Section)."""
        return self._paged(f"/policy/{PAB_KINDS[kind]}")

    def create_section(self, kind: str, name: str) -> str:
        r = self.request("POST", f"/policy/{PAB_KINDS[kind]}/sections", json={"name": name}) or {}
        return r.get("id") or (r.get("data") or {}).get("id")

    def delete_section(self, kind: str, section_id: str) -> None:
        self.request("DELETE", f"/policy/{PAB_KINDS[kind]}/sections/{section_id}")

    def move(self, kind: str, moves: list[dict]) -> None:
        """PATCH positions: up to 100 moves, applied in order and atomically."""
        self.request("PATCH", f"/policy/{PAB_KINDS[kind]}/positions", json={"moves": moves})

    def update(self, kind: str, obj_id: str, body: dict) -> dict:
        return self.request("PATCH", f"/policy/{PAB_KINDS[kind]}/rules/{obj_id}", json=body)

    def get(self, kind: str, obj_id: str) -> dict:
        return self.request("GET", f"/policy/{PAB_KINDS[kind]}/rules/{obj_id}") or {}

    def _paged(self, path: str, max_items: int = 200_000) -> list[dict]:
        """Every item of a Prisma Browser list. Pages come back with pageInfo {hasNextPage, cursor}; the cursor is
        sent back as ?cursor=. Asks for 500 per page and falls back to 100 if the tenant refuses the larger size."""
        out, cursor, size = [], None, 500
        while len(out) < max_items:
            params = {"limit": size, **({"cursor": cursor} if cursor else {})}
            try:
                data = self.request("GET", path, params=params) or {}
            except ApiError as e:
                if e.status == 400 and size > 100:
                    size = 100
                    continue
                raise
            out += data.get("data") or []
            info = data.get("pageInfo") or data.get("pagination") or {}
            nxt = info.get("cursor") or info.get("nextCursor") or data.get("nextCursor")
            if not data.get("data") or not nxt or info.get("hasNextPage") is False or nxt == cursor:
                break
            cursor = nxt
        return out[:max_items]

    def list_user_groups(self) -> list[dict]:
        """Groups a rule can scope to: sso (synced through the Cloud Identity Engine) and local."""
        return self._paged("/user-groups")

    def list_users(self) -> list[dict]:
        return self._paged("/users")

    def delete(self, kind: str, obj_id: str) -> None:
        self.request("DELETE", f"/policy/{PAB_KINDS[kind]}/rules/{obj_id}")
        if kind in self._rules:
            self._rules[kind] = {n: i for n, i in self._rules[kind].items() if i.get("id") != obj_id}

    # ---- catalog (predefined App-ID) applications
    def find_catalog_app(self, name: str) -> dict | None:
        """A Prisma Browser catalog app by exact name or catalog_name (case-insensitive)."""
        want = name.strip().lower()
        data = self.request("GET", "/applications", params={"type": "catalog", "name": name, "limit": 100}) or {}
        for item in data.get("data") or []:
            if want in (str(item.get("name", "")).lower(), str(item.get("catalog_name", "")).lower()):
                return item
        return None

    def list_custom_apps(self) -> list[dict]:
        return self._paged("/applications/type/custom")

    # ---- application objects (custom / private / non-web)
    def find_app(self, name: str, typ: str = "custom") -> dict | None:
        data = self.request("GET", f"/applications/type/{typ}", params={"name": name, "limit": 100})
        for item in (data.get("data") or []) if isinstance(data, dict) else []:
            if item.get("name") == name:
                return item
        return None

    def find_any_app(self, name: str) -> dict | None:
        """A custom, private or non-web app by exact name (what "@app:<name>" refers to)."""
        for typ in ("custom", "private", "non-web"):
            found = self.find_app(name, typ)
            if found:
                return found
        return None

    @staticmethod
    def _app_body(body: dict, typ: str = "custom") -> dict:
        """Packs give URLs as plain strings; the API wants [{"url": ...}]. Private apps also need primaryUrl."""
        out = {"type": typ} | body
        if typ in ("custom", "private") and isinstance(out.get("urls"), list):
            out["urls"] = [u if isinstance(u, dict) else {"url": str(u)} for u in out["urls"]]
        if not out.get("cidrs"):
            out.pop("cidrs", None)
        if typ == "private" and not out.get("primaryUrl") and out.get("urls"):
            out["primaryUrl"] = out["urls"][0]["url"]
        if typ == "non-web":
            out.pop("urls", None)
            out["port"] = str(out.get("port", ""))
        return out

    def find_device_group(self, name: str) -> dict | None:
        if self._dgs is None:
            self._dgs = self._paged("/device-groups")
        return next((g for g in self._dgs if g.get("name") == name), None)

    def create_device_group(self, body: dict) -> dict:
        made = self.request("POST", "/device-groups", json=body) or {}
        self._dgs = None
        return made

    def update_device_group(self, obj_id: str, body: dict) -> dict:
        return self.request("PATCH", f"/device-groups/{obj_id}",
                            json={k: v for k, v in body.items() if k in ("name", "attributes")}) or {}

    def delete_device_group(self, obj_id: str) -> None:
        self.request("DELETE", f"/device-groups/{obj_id}")
        self._dgs = None

    def create_app(self, body: dict, typ: str = "custom") -> dict:
        return self.request("POST", f"/applications/type/{typ}", json=self._app_body(body, typ))

    def update_app(self, obj_id: str, body: dict, typ: str = "custom") -> dict:
        return self.request("PATCH", f"/applications/type/{typ}/{obj_id}", json=self._app_body(body, typ))

    def delete_app(self, obj_id: str, typ: str = "custom") -> None:
        self.request("DELETE", f"/applications/type/{typ}/{obj_id}")

    def publish(self, description: str) -> bool:
        """Publish the draft. Returns False if there was nothing to publish."""
        try:
            self.request("POST", "/configuration-management/draft/publish",
                         json={"description": description})
            return True
        except ApiError as e:
            if e.status == 409:
                return False
            raise


class DlpClient(_Rest):
    """Enterprise DLP API (separate host, same service account): data profiles for Prisma Browser / Access."""

    def __init__(self, tokens: TokenProvider, base: str = DLP_BASE, **kw):
        super().__init__(tokens, base, **kw)

    def list_data_profiles(self, size: int = 100) -> list[dict]:
        out: list[dict] = []
        for page in range(50):
            data = self.request("GET", "/v2/api/data-profiles", params={"page": page, "size": size})
            items = (data.get("content") or data.get("data") or data.get("items") or []) if isinstance(data, dict) \
                else (data if isinstance(data, list) else [])
            out += [i for i in items if isinstance(i, dict) and i.get("id") is not None]
            total_pages = data.get("totalPages") if isinstance(data, dict) else None
            last = data.get("last") if isinstance(data, dict) else None
            if not items or len(items) < size or last is True or (total_pages and page + 1 >= total_pages):
                break
        seen, uniq = set(), []
        for i in out:
            if str(i["id"]) not in seen:
                seen.add(str(i["id"]))
                uniq.append(i)
        return sorted(uniq, key=lambda i: str(i.get("name", "")).lower())


    # ---- data profiles the toolkit creates
    def find_profile(self, name: str) -> dict | None:
        """A data profile by name. The (often long) profile list is read once and refreshed after writes."""
        if getattr(self, "_profiles", None) is None:
            self._profiles = self.list_data_profiles()
        return next((p for p in self._profiles if p.get("name") == name), None)

    # SCM's own DLP pages create profiles through the v1 API with these headers; the documented v2 create returns
    # HTTP 500 on some tenants, so v1 is tried first and v2 is the fallback.
    SCM_UI_HEADERS = {"client-name": "dlp-micro-app", "service-name": "dlp-micro-app"}
    FILTERING_KEY = "inline"     # pack-only key in a profile body: {action, non_file_based} for the data filtering profile

    @staticmethod
    def _v1_body(body: dict) -> dict:
        """Pack/v2 profile body -> the {"dataProfile": ...} shape SCM sends to /v1/api/data-profile/create."""
        import copy
        rules = copy.deepcopy(body.get("detection_rules") or [])
        for r in rules:
            et = r.get("expression_tree") or {}
            if et.get("operator_type"):
                et["operator_type"] = str(et["operator_type"]).upper()
            et.setdefault("groupLayer", 1)
            et.setdefault("rule_item", None)
            for s in et.get("sub_expressions") or []:
                s.setdefault("operator_type", None)
                s.setdefault("sub_expressions", [])
                ri = s.get("rule_item") or {}
                ri.pop("match_type", None)
                ri.setdefault("by_unique_count", False)
                ri.setdefault("local_supported", True)
        dp = {"name": body["name"], "profile_status": "active", "profile_type": "custom", "status": "non_hidden",
              "type": body.get("profile_type", "advanced"), "schema_version": 2,
              "detection_rules": rules, "scan_coverage_types": ["content"]}
        if body.get("description"):
            dp["description"] = body["description"]
        return {"dataProfile": dp}

    def list_patterns(self) -> list[dict]:
        """Every data pattern on the tenant (predefined and custom). Pattern IDs differ between tenants, so the
        profile's patterns are looked up by name on each tenant."""
        if getattr(self, "_patterns", None) is None:
            out, page = [], 0
            while page < 100:
                d = self.request("GET", "/v2/api/data-patterns", params={"page": page, "size": 100}) or {}
                items = d.get("content") if isinstance(d, dict) else d
                out += items or []
                if not isinstance(d, dict) or d.get("last", True) or not items:
                    break
                page += 1
            self._patterns = out
        return self._patterns

    def resolve_patterns(self, body: dict) -> dict:
        """Point each rule item at this tenant's pattern with the same name (id and version)."""
        import copy
        body = copy.deepcopy(body)
        by_name = {str(x.get("name", "")).strip().lower(): x for x in self.list_patterns()}
        def walk(node):
            ri = node.get("rule_item")
            if isinstance(ri, dict) and ri.get("name"):
                pat = by_name.get(str(ri["name"]).strip().lower())
                if not pat:
                    raise ApiError(404, f"data pattern '{ri['name']}' does not exist on this tenant")
                ri["id"] = pat.get("id", ri.get("id"))
                if pat.get("version") is not None:
                    ri["version"] = pat["version"]
            for sub in node.get("sub_expressions") or []:
                walk(sub)
        for r in body.get("detection_rules") or []:
            if r.get("expression_tree"):
                walk(r["expression_tree"])
        return body

    def create_profile(self, body: dict) -> dict:
        self._profiles = None
        body = {k: v for k, v in body.items() if k != self.FILTERING_KEY}
        body = self.resolve_patterns(body)
        try:
            return self.request("POST", "/v1/api/data-profile/create", json=self._v1_body(body),
                                headers=self.SCM_UI_HEADERS) or {}
        except ApiError as v1_err:
            try:
                return self.request("POST", "/v2/api/data-profiles", json=body) or {}
            except ApiError as v2_err:
                # the v1 (SCM) error is the meaningful one; the documented v2 call often only says HTTP 500
                raise ApiError(v1_err.status, f"{v1_err} (fallback v2 create: {str(v2_err)[:120]})") from v1_err

    def find_filtering_profile(self, profile_id: str, name: str) -> dict | None:
        """The data filtering profile Enterprise DLP makes for each data profile (what Prisma Access and the
        firewalls enforce: action, file / non-file inspection)."""
        for page in range(10):
            data = self.request("GET", "/v1/api/data-filtering-profile", headers=self.SCM_UI_HEADERS,
                                params={"sort": "-updated_at", "page": page, "limit": 100, "name": name}) or {}
            for f in data.get("resources") or []:
                if str(f.get("profile_id")) == str(profile_id) or (not profile_id and f.get("name") == name):
                    return f
            pg = data.get("page") or {}
            if page + 1 >= int(pg.get("total_pages") or 1):
                return None
        return None

    def set_filtering(self, profile_id: str, name: str, action: str = "block", non_file_based: bool = True,
                      wait: int = 60) -> bool:
        """Set the action (alert/block) and non-file (inline text) inspection on the profile's data filtering
        profile, as SCM does on save. It appears a moment after the data profile, so this waits for it."""
        deadline = time.time() + wait
        while True:
            f = self.find_filtering_profile(profile_id, name)
            if f or time.time() >= deadline:
                break
            time.sleep(5)
        if not f:
            return False
        full = self.request("GET", f"/v1/api/data-filtering-profile/{f['id']}", headers=self.SCM_UI_HEADERS) or f
        yn = "yes" if non_file_based else "no"
        if (full.get("rule1") or {}).get("action") == action and full.get("non-file-based", full.get("nonFileBased")) == yn:
            return True   # already set: no write (delta push)
        full["rule1"] = {**(full.get("rule1") or {}), "action": action}
        full.update({"non-file-based": yn, "nonFileBased": yn, "fileBased": full.get("file-based", "yes"),
                     "action": action})
        self.request("PUT", "/v1/api/data-filtering-profile", json=full, headers=self.SCM_UI_HEADERS)
        return True

    def update_profile(self, profile_id: str, body: dict) -> dict:
        self._profiles = None
        return self.request("PUT", f"/v2/api/data-profiles/{profile_id}", json=body) or {}

    def delete_profile(self, profile_id: str) -> None:
        self._profiles = None
        self.request("DELETE", f"/v2/api/data-profiles/{profile_id}")


# --------------------------------------------------------------------------- Endpoint DLP (Enterprise DLP API v2)
EDLP_KINDS = {"edlp_policy": "/v2/api/endpoint-policies"}


class EdlpClient(DlpClient):
    """Endpoint DLP policy rules. The public reference gives paths but no body schema, so pack bodies are
    converted by engine.edlp_body() - the one place to adjust once a tenant shows the real shape."""

    def _items(self, data) -> list[dict]:
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for k in ("content", "data", "items", "policies", "results"):
                if isinstance(data.get(k), list):
                    return data[k]
        return []

    def list(self, kind: str, size: int = 100) -> list[dict]:
        out: list[dict] = []
        for page in range(50):
            data = self.request("GET", EDLP_KINDS[kind], params={"page": page, "size": size})
            items = self._items(data)
            out += items
            if not items or len(items) < size or (isinstance(data, dict) and data.get("last") is True):
                break
        return out

    def find(self, kind: str, name: str) -> dict | None:
        for o in self.list(kind):
            if o.get("name") == name:
                return o
        return None

    def create(self, kind: str, body: dict) -> dict:
        return self.request("POST", EDLP_KINDS[kind], json=body) or {}

    def update(self, kind: str, oid: str, body: dict) -> dict:
        return self.request("PUT", f"{EDLP_KINDS[kind]}/{oid}", json=body) or {}

    def delete(self, kind: str, oid: str) -> None:
        self.request("DELETE", f"{EDLP_KINDS[kind]}/{oid}")

    def raw(self, path: str, size: int = 20):
        return self.request("GET", path, params={"page": 0, "size": size})


# --------------------------------------------------------------------------- Cloud Identity Engine Directory Sync
CIE_BASE = "https://api.sase.paloaltonetworks.com/cie/directory-sync/v1"


class CieClient(_Rest):
    """Read-only Cloud Identity Engine Directory Sync (paths from the published OpenAPI spec)."""

    def __init__(self, tokens: TokenProvider, base: str = CIE_BASE, **kw):
        super().__init__(tokens, base, **kw)

    def domains(self) -> list[dict]:
        return (self.request("GET", "/domains") or {}).get("result") or []

    def _objects(self, what: str, domain: str, attrs: list[str] | None, limit: int) -> list[dict]:
        out, page = [], 1
        while len(out) < limit:
            body = {"domain": domain, "pageNum": page, "pageSz": min(1000, limit)}
            if attrs:
                body.update(attrs=attrs, useNormalizedAttrs="True")
            res = (self.request("POST", f"/cache-{what}", json=body) or {}).get("result") or {}
            objs = [o for d in ((res.get("data") or {}).get("domains") or []) for o in d.get("objects") or []]
            out += objs
            if not objs or not res.get("remains"):
                break
            page += 1
        return out[:limit]

    def groups(self, domain: str, limit: int = 2000) -> list[dict]:
        return self._objects("groups", domain, ["Common-Name", "Name", "Distinguished Name", "SAM Account Name"], limit)

    def users(self, domain: str, limit: int = 2000) -> list[dict]:
        return self._objects("users", domain, ["Common-Name", "Mail", "User Principal Name", "Name",
                                               "Distinguished Name", "SAM Account Name"], limit)
