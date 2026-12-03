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

import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, Iterator, List, Optional

import requests

from .. import http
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
            sys.exit("Google support needs google-auth: pip install 'agent-perms[google]'")
        creds = service_account.Credentials.from_service_account_file(
            key_file, scopes=SCOPES + ([USAGE_SCOPE] if usage else []), subject=admin_email)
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

    def last_activity(self, client_id: str, start_time: str) -> Optional[str]:
        """Time of the newest OAuth token API call by this app, across all users, since start_time."""
        data = self._get(f"{REPORTS}/activity/users/all/applications/token", {
            "eventName": "activity",
            "filters": f"client_id=={client_id}",
            "startTime": start_time,
            "maxResults": 1,
        })
        items = data.get("items", [])
        return items[0]["id"]["time"] if items else None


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
