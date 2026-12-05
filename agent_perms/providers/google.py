"""Google Workspace: list third-party OAuth tokens for every user.

APIs used (read-only):
  GET admin/directory/v1/users?customer=my_customer        (users.list)
  GET admin/directory/v1/users/{userKey}/tokens             (tokens.list)

OAuth scopes needed:
  https://www.googleapis.com/auth/admin.directory.user.readonly
  https://www.googleapis.com/auth/admin.directory.user.security

With --last-used it also reads the OAuth token audit log
  GET admin/reports/v1/activity/users/all/applications/token?eventName=activity
which needs https://www.googleapis.com/auth/admin.reports.audit.readonly.

The second scope is named "security" but the tokens.list call only reads. agent-perms
never calls tokens.delete; it prints commands for you to run.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, Iterator, List, Optional

import requests

from .. import http
from ..errors import fail
from ..models import Grant

BASE = "https://admin.googleapis.com/admin/directory/v1"
REPORTS = "https://admin.googleapis.com/admin/reports/v1"
SCOPES = [
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.user.security",
]
# Only needed for --last-used.
USAGE_SCOPE = "https://www.googleapis.com/auth/admin.reports.audit.readonly"


class GoogleClient:
    def __init__(self, session: requests.Session):
        self.s = session

    @classmethod
    def from_service_account(cls, key_file: str, admin_email: str, usage: bool = False) -> "GoogleClient":
        try:
            from google.oauth2 import service_account
            from google.auth.transport.requests import AuthorizedSession
        except ImportError:  # pragma: no cover
            fail("Google support needs google-auth: pip install 'agent-perms[google]'")
        try:
            creds = service_account.Credentials.from_service_account_file(
                key_file, scopes=SCOPES + ([USAGE_SCOPE] if usage else []), subject=admin_email)
        except (OSError, ValueError, TypeError, AttributeError) as e:
            # JSON arrays and numbers make google-auth raise AttributeError before MalformedError.
            fail(f"Could not read service account key {key_file}: {e}")
        return cls(AuthorizedSession(creds))

    @classmethod
    def from_token(cls, token: str) -> "GoogleClient":
        s = requests.Session()
        s.headers["Authorization"] = f"Bearer {token}"
        return cls(s)

    def _get(self, url: str, params: Optional[dict] = None) -> dict:
        r = http.get(self.s, url, params=params)
        if r.status_code == 404:
            return {}
        r.raise_for_status()
        try:
            data = r.json()
        except ValueError as e:
            raise ValueError(f"Google returned a non-JSON body from {url}") from e
        if not isinstance(data, dict):
            raise ValueError(f"Google returned an unexpected response from {url}")
        return data

    def users(self, domain: Optional[str] = None) -> Iterator[dict]:
        params = {"maxResults": 500, "projection": "basic", "query": "isSuspended=false"}
        if domain:
            params["domain"] = domain
        else:
            params["customer"] = "my_customer"
        seen = set()
        while True:
            data = self._get(f"{BASE}/users", params)
            users = data.get("users", [])
            if users is None:
                users = []
            if not isinstance(users, list):
                raise ValueError("Google users.list returned an unexpected users field")
            for u in users:
                if isinstance(u, dict) and isinstance(u.get("primaryEmail"), str) and u["primaryEmail"]:
                    yield u
            token = data.get("nextPageToken")
            if not isinstance(token, str) or not token or token in seen:
                return
            seen.add(token)
            params["pageToken"] = token

    def tokens(self, user_key: str) -> List[dict]:
        items = self._get(f"{BASE}/users/{user_key}/tokens").get("items", [])
        if items is None:
            return []
        if not isinstance(items, list):
            raise ValueError(f"Google tokens.list for {user_key} returned an unexpected items field")
        return [t for t in items if isinstance(t, dict)]

    def last_activity(self, client_id: str, start_time: str) -> Optional[str]:
        """Time of the newest OAuth token API call by this app, across all users, since start_time."""
        data = self._get(f"{REPORTS}/activity/users/all/applications/token", {
            "eventName": "activity",
            "filters": f"client_id=={client_id}",
            "startTime": start_time,
            "maxResults": 1,
        })
        items = data.get("items") or []
        if not isinstance(items, list) or not items or not isinstance(items[0], dict):
            return None
        ident = items[0].get("id")
        if not isinstance(ident, dict):
            return None
        when = ident.get("time")
        return when if isinstance(when, str) else None


def last_used(client: GoogleClient, client_ids: List[str], days: int,
              progress: Optional[Callable[[str], None]] = None) -> Dict[str, Optional[str]]:
    """Map client ID -> newest activity time in the last `days` days (None if none seen)."""
    start = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    out: Dict[str, Optional[str]] = {}
    for i, cid in enumerate(client_ids, 1):
        if progress and i % 25 == 0:
            progress(f"google: checked last use for {i}/{len(client_ids)} apps")
        out[cid] = client.last_activity(cid, start)
    return out


def collect(client: GoogleClient, domain: Optional[str] = None,
            progress: Optional[Callable[[str], None]] = None, workers: int = 8) -> List[Grant]:
    emails = [u["primaryEmail"] for u in client.users(domain)]
    if progress:
        progress(f"google: {len(emails)} active users, reading their OAuth tokens")
    done = [0]

    def user_grants(email: str) -> List[Grant]:
        out = [token_to_grant(email, tok) for tok in client.tokens(email)]
        done[0] += 1
        if progress and done[0] % 200 == 0:
            progress(f"google: read tokens for {done[0]}/{len(emails)} users")
        return out

    grants: List[Grant] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for chunk in pool.map(user_grants, emails):
            grants.extend(chunk)
    return grants


def _strings(value) -> List[str]:
    if isinstance(value, str):
        return [s for s in value.split() if s]
    if isinstance(value, list):
        return [s for s in value if isinstance(s, str) and s]
    return []


def token_to_grant(email: str, tok: dict) -> Grant:
    return Grant(
        platform="google",
        app_id=str(tok.get("clientId") or ""),
        app_name=tok.get("displayText") or tok.get("clientId") or "unknown",
        scopes=_strings(tok.get("scopes")),
        user=email,
        grant_type="delegated",
        consent="user",
    )
