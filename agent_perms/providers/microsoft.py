"""Microsoft 365 / Entra ID: list delegated and application permissions held by third-party apps.

APIs used (read-only, Microsoft Graph v1.0):
  GET /servicePrincipals                          enterprise apps in the tenant
  GET /oauth2PermissionGrants                     delegated permissions (user or admin consent)
  GET /servicePrincipals/{id}/appRoleAssignments  application permissions (app-only)
  GET /servicePrincipals/{resourceId}             to turn appRoleIds into names like Mail.Read
  GET /users                                      to turn user object ids into UPNs

With --last-used it also reads
  GET /beta/reports/servicePrincipalSignInActivities      last sign-in per app (needs AuditLog.Read.All)

Graph permissions needed: Directory.Read.All (covers all of the above), or the narrower set
Application.Read.All + DelegatedPermissionGrant.Read.All + User.ReadBasic.All.
"""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterator, List, Optional

import requests

from .. import http
from ..errors import fail
from ..models import Grant

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_BETA = "https://graph.microsoft.com/beta"
# Tenants that own Microsoft's first-party apps. Their grants are not third-party consent.
MICROSOFT_TENANTS = {
    "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
    "72f988bf-86f1-41af-91ab-2d7cd011db47",
}
SP_FIELDS = "id,appId,displayName,appOwnerOrganizationId,publisherName,verifiedPublisher,servicePrincipalType,accountEnabled"


class GraphClient:
    def __init__(self, session: requests.Session):
        self.s = session
        self._roles: Dict[str, Dict[str, str]] = {}
        self._lock = threading.Lock()

    @classmethod
    def from_client_secret(cls, tenant: str, client_id: str, secret: str) -> "GraphClient":
        url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
        try:
            r = requests.post(
                url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": client_id,
                    "client_secret": secret,
                    "scope": "https://graph.microsoft.com/.default",
                },
                timeout=60,
            )
        except requests.RequestException as e:
            fail(f"Microsoft sign-in failed: could not reach the token endpoint ({e.__class__.__name__}).")
        if r.status_code != 200:
            hint = ""
            if r.status_code == 401:
                hint = "The client id or secret was rejected. "
            elif r.status_code == 400:
                hint = "The tenant id, client id, or secret was not accepted. "
            fail(f"Microsoft sign-in failed: HTTP {r.status_code}. {hint}{r.text[:300]}")
        try:
            body = r.json()
        except ValueError:
            fail("Microsoft sign-in failed: the token endpoint returned a non-JSON body.")
        token = body.get("access_token") if isinstance(body, dict) else None
        if not token:
            fail("Microsoft sign-in failed: the token response had no access_token.")
        return cls.from_token(token)

    @classmethod
    def from_token(cls, token: str) -> "GraphClient":
        s = requests.Session()
        s.headers["Authorization"] = f"Bearer {token}"
        return cls(s)

    def _pages(self, url: str, params: Optional[dict] = None) -> Iterator[dict]:
        seen = set()
        while url:
            if url in seen:
                return
            seen.add(url)
            r = http.get(self.s, url, params=params)
            r.raise_for_status()
            try:
                data = r.json()
            except ValueError as e:
                raise ValueError(f"Microsoft Graph returned a non-JSON body from {url}") from e
            if not isinstance(data, dict):
                raise ValueError(f"Microsoft Graph returned an unexpected response from {url}")
            rows = data.get("value", [])
            if rows is None:
                rows = []
            if not isinstance(rows, list):
                raise ValueError(f"Microsoft Graph returned an unexpected value field from {url}")
            for row in rows:
                if isinstance(row, dict):
                    yield row
            nxt = data.get("@odata.nextLink")
            url, params = (nxt if isinstance(nxt, str) and nxt else None), None

    def service_principals(self) -> List[dict]:
        return list(self._pages(f"{GRAPH}/servicePrincipals", {"$select": SP_FIELDS, "$top": "999"}))

    def delegated_grants(self) -> List[dict]:
        return list(self._pages(f"{GRAPH}/oauth2PermissionGrants", {"$top": "999"}))

    def app_role_assignments(self, sp_id: str) -> List[dict]:
        return list(self._pages(f"{GRAPH}/servicePrincipals/{sp_id}/appRoleAssignments"))

    def users(self) -> Dict[str, str]:
        return {u["id"]: u.get("userPrincipalName") or u["id"]
                for u in self._pages(f"{GRAPH}/users", {"$select": "id,userPrincipalName", "$top": "999"})
                if isinstance(u.get("id"), str)}

    def sign_in_activity(self) -> Dict[str, Optional[str]]:
        """appId -> lastSignInDateTime (beta API; needs AuditLog.Read.All)."""
        out: Dict[str, Optional[str]] = {}
        for a in self._pages(f"{GRAPH_BETA}/reports/servicePrincipalSignInActivities"):
            activity = a.get("lastSignInActivity")
            last = activity.get("lastSignInDateTime") if isinstance(activity, dict) else None
            if isinstance(a.get("appId"), str):
                out[a["appId"]] = last if isinstance(last, str) else None
        return out

    def role_name(self, resource_id: str, role_id: str) -> str:
        with self._lock:
            cached = self._roles.get(resource_id)
        if cached is None:
            r = http.get(self.s, f"{GRAPH}/servicePrincipals/{resource_id}", params={"$select": "appRoles"})
            roles: List = []
            if r.ok:
                try:
                    body = r.json()
                except ValueError:
                    body = {}
                if isinstance(body, dict) and isinstance(body.get("appRoles"), list):
                    roles = body["appRoles"]
            cached = {x["id"]: x.get("value") or x["id"] for x in roles if isinstance(x, dict) and x.get("id")}
            with self._lock:
                self._roles[resource_id] = cached
        return cached.get(role_id, role_id)


def _verified(sp: dict) -> bool:
    pub = sp.get("verifiedPublisher")
    return bool(pub.get("verifiedPublisherId")) if isinstance(pub, dict) else False


def is_third_party(sp: dict) -> bool:
    if sp.get("servicePrincipalType") not in (None, "Application"):
        return False  # managed identities, legacy, social IdP
    return sp.get("appOwnerOrganizationId") not in MICROSOFT_TENANTS


def collect(client: GraphClient, progress: Optional[Callable[[str], None]] = None, workers: int = 8) -> List[Grant]:
    sps = [sp for sp in client.service_principals() if isinstance(sp.get("id"), str)]
    by_id = {sp["id"]: sp for sp in sps}
    third = {sp["id"]: sp for sp in sps if is_third_party(sp)}
    if progress:
        progress(f"microsoft: {len(sps)} service principals, {len(third)} third-party")

    grants: List[Grant] = []
    delegated = [g for g in client.delegated_grants() if g.get("clientId") in third]
    users = client.users() if any(g.get("consentType") == "Principal" for g in delegated) else {}

    for g in delegated:
        sp = third[g["clientId"]]
        tenant_wide = g.get("consentType") == "AllPrincipals"
        raw_scope = g.get("scope") if isinstance(g.get("scope"), str) else ""
        principal = g.get("principalId")
        resource_sp = by_id.get(g.get("resourceId"))
        grant_id = g.get("id")
        grants.append(Grant(
            platform="microsoft",
            app_id=sp.get("appId", sp["id"]),
            app_name=sp.get("displayName", "unknown"),
            scopes=[s for s in raw_scope.split() if s],
            user=None if tenant_wide else users.get(principal, principal if isinstance(principal, str) else None),
            grant_type="delegated",
            consent="tenant" if tenant_wide else "user",
            grant_id=grant_id if isinstance(grant_id, str) and grant_id else None,
            sp_id=sp["id"],
            resource=resource_sp.get("displayName") if isinstance(resource_sp, dict) else None,
            publisher=sp.get("publisherName"),
            verified_publisher=_verified(sp),
        ))

    done = [0]

    def app_grants(sp: dict) -> List[Grant]:
        out = []
        for a in client.app_role_assignments(sp["id"]):
            if not a.get("resourceId") or not a.get("appRoleId"):
                continue
            grant_id = a.get("id")
            out.append(Grant(
                platform="microsoft",
                app_id=sp.get("appId", sp["id"]),
                app_name=sp.get("displayName", "unknown"),
                scopes=[client.role_name(a["resourceId"], a["appRoleId"])],
                user=None,
                grant_type="application",
                consent="app-only",
                grant_id=grant_id if isinstance(grant_id, str) and grant_id else None,
                sp_id=sp["id"],
                resource=a.get("resourceDisplayName"),
                publisher=sp.get("publisherName"),
                verified_publisher=_verified(sp),
            ))
        done[0] += 1
        if progress and done[0] % 100 == 0:
            progress(f"microsoft: checked app permissions for {done[0]}/{len(third)} apps")
        return out

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for chunk in pool.map(app_grants, list(third.values())):
            grants.extend(chunk)
    return grants


def last_used(client: GraphClient, app_ids: List[str], days: int,
              progress: Optional[Callable[[str], None]] = None) -> Dict[str, Optional[str]]:
    """Map appId -> last sign-in time. Apps with no record map to None (no sign-in seen)."""
    activity = client.sign_in_activity()
    return {a: activity.get(a) for a in app_ids}
