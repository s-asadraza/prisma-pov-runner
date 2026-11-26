"""OAuth2 client-credentials auth for Strata Cloud Manager / SASE APIs."""

from __future__ import annotations

import time

import requests

TOKEN_URL = "https://auth.apps.paloaltonetworks.com/oauth2/access_token"


class AuthError(RuntimeError):
    pass


class TokenProvider:
    """Fetches and caches a bearer token scoped to one TSG. Refreshes ~60s before expiry."""

    def __init__(self, client_id: str, client_secret: str, tsg_id: str,
                 token_url: str = TOKEN_URL, session: requests.Session | None = None):
        if not (client_id and client_secret and tsg_id):
            raise AuthError("client_id, client_secret and tsg_id are all required")
        self.client_id = client_id
        self.client_secret = client_secret
        self.tsg_id = str(tsg_id)
        self.token_url = token_url
        self.session = session or requests.Session()
        self._token: str | None = None
        self._expires_at = 0.0

    def token(self, force: bool = False) -> str:
        if not force and self._token and time.time() < self._expires_at - 60:
            return self._token
        resp = self.session.post(
            self.token_url,
            data={"grant_type": "client_credentials", "scope": f"tsg_id:{self.tsg_id}"},
            auth=(self.client_id, self.client_secret),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        if resp.status_code != 200:
            raise AuthError(f"Token request failed ({resp.status_code}): {resp.text[:500]}")
        data = resp.json()
        self._token = data["access_token"]
        self._expires_at = time.time() + int(data.get("expires_in", 899))
        return self._token
