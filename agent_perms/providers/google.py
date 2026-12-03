"""Google Workspace: list third-party OAuth tokens for every user.

APIs used (read-only):
  GET admin/directory/v1/users?customer=my_customer        (users.list)
  GET admin/directory/v1/users/{userKey}/tokens             (tokens.list)

OAuth scopes needed:
  https://www.googleapis.com/auth/admin.directory.user.readonly
  https://www.googleapis.com/auth/admin.directory.user.security

The second scope is named "security" but the tokens.list call only reads. agent-perms
never calls tokens.delete; it prints commands for you to run.
"""
from __future__ import annotations

import sys
from typing import Callable, Iterator, List, Optional

import requests

from ..models import Grant

BASE = "https://admin.googleapis.com/admin/directory/v1"
SCOPES = [
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.user.security",
]


class GoogleClient:
    def __init__(self, session: requests.Session):
        self.s = session

    @classmethod
    def from_service_account(cls, key_file: str, admin_email: str) -> "GoogleClient":
        try:
            from google.oauth2 import service_account
            from google.auth.transport.requests import AuthorizedSession
        except ImportError:  # pragma: no cover
            sys.exit("Google support needs google-auth: pip install 'agent-perms[google]'")
        creds = service_account.Credentials.from_service_account_file(key_file, scopes=SCOPES, subject=admin_email)
        return cls(AuthorizedSession(creds))

    @classmethod
    def from_token(cls, token: str) -> "GoogleClient":
        s = requests.Session()
        s.headers["Authorization"] = f"Bearer {token}"
        return cls(s)

    def _get(self, url: str, params: Optional[dict] = None) -> dict:
        r = self.s.get(url, params=params, timeout=60)
        if r.status_code == 404:
            return {}
        r.raise_for_status()
        return r.json()

    def users(self, domain: Optional[str] = None) -> Iterator[dict]:
        params = {"maxResults": 500, "projection": "basic", "query": "isSuspended=false"}
        if domain:
            params["domain"] = domain
        else:
            params["customer"] = "my_customer"
        while True:
            data = self._get(f"{BASE}/users", params)
            yield from data.get("users", [])
            token = data.get("nextPageToken")
            if not token:
                return
            params["pageToken"] = token

    def tokens(self, user_key: str) -> List[dict]:
        return self._get(f"{BASE}/users/{user_key}/tokens").get("items", [])


def collect(client: GoogleClient, domain: Optional[str] = None,
            progress: Optional[Callable[[str], None]] = None) -> List[Grant]:
    grants: List[Grant] = []
    for i, user in enumerate(client.users(domain), 1):
        email = user["primaryEmail"]
        if progress and i % 25 == 0:
            progress(f"google: scanned {i} users")
        for tok in client.tokens(email):
            grants.append(token_to_grant(email, tok))
    return grants


def token_to_grant(email: str, tok: dict) -> Grant:
    return Grant(
        platform="google",
        app_id=tok.get("clientId", ""),
        app_name=tok.get("displayText") or tok.get("clientId", "unknown"),
        scopes=list(tok.get("scopes", [])),
        user=email,
        grant_type="delegated",
        consent="user",
    )
