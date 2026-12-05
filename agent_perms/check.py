"""`agent-perms check`: test credentials against each API the scan uses and explain what is missing."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import requests

from . import http

# (label, required, remedy)
GOOGLE_FIX = {
    "users": "Delegate https://www.googleapis.com/auth/admin.directory.user.readonly to the service account, and make "
             "sure --google-admin is an admin with the Users > Read privilege.",
    "tokens": "Delegate https://www.googleapis.com/auth/admin.directory.user.security, and give the admin the "
              "Security > User Security Management privilege.",
    "usage": "Optional, for --last-used: delegate https://www.googleapis.com/auth/admin.reports.audit.readonly and give "
             "the admin the Reports privilege.",
}
MS_FIX = {
    "apps": "Grant Application.Read.All or Directory.Read.All (or sign in to Azure CLI as Global Reader).",
    "grants": "Grant DelegatedPermissionGrant.Read.All or Directory.Read.All.",
    "users": "Grant User.ReadBasic.All or Directory.Read.All (used to show user names).",
    "usage": "Optional, for --last-used: grant AuditLog.Read.All (signed-in users also need Reports Reader or "
             "Security Reader).",
}


AUTH_FIX = {
    "google": ("HTTP 401 means the credentials were rejected, not that a scope is missing. "
               "Refresh the access token, or check the service account key and --google-admin."),
    "microsoft": ("HTTP 401 means the token was rejected, not that a permission is missing. "
                  "Get a new Microsoft Graph token, or check the client secret."),
}
RATE_FIX = "The API rate-limited this request after retries. Wait and run `agent-perms check` again."


def _message(r: requests.Response) -> str:
    msg = ""
    try:
        body = r.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            msg = str(err.get("message") or "")
        elif isinstance(err, str):
            msg = err
    if not msg:
        msg = (getattr(r, "text", "") or "")[:200]
    return f"HTTP {r.status_code} {msg}".strip()


def _probe(session, url: str, params: Dict) -> tuple[bool, str]:
    try:
        r = http.get(session, url, params=params, retries=2)
    except requests.RequestException as e:
        return False, f"network error ({e.__class__.__name__})"
    if http.is_rate_limited(r):
        return False, f"HTTP {r.status_code} rate limited"
    if r.status_code < 400:
        try:
            body = r.json()
        except ValueError:
            return False, f"HTTP {r.status_code} non-JSON response"
        if not isinstance(body, dict):
            return False, f"HTTP {r.status_code} unexpected response"
        return True, "ok"
    return False, _message(r)


def _choose_fix(platform: str, detail: str, permission_fix: str) -> str:
    if detail.startswith("HTTP 401"):
        return AUTH_FIX[platform]
    if "rate limited" in detail:
        return RATE_FIX
    return permission_fix


def _first_email(r: requests.Response) -> Optional[str]:
    if r.status_code >= 400:
        return None
    try:
        body = r.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    users = body.get("users") or []
    if not isinstance(users, list) or not users or not isinstance(users[0], dict):
        return None
    email = users[0].get("primaryEmail")
    return email if isinstance(email, str) and email else None


def check_google(client, domain: str = None) -> List[Dict]:
    from .providers.google import BASE, REPORTS

    results = []
    params = {"maxResults": 1, "projection": "basic"}
    params.update({"domain": domain} if domain else {"customer": "my_customer"})
    ok, detail = _probe(client.s, f"{BASE}/users", params)
    results.append({"check": "List users", "required": True, "ok": ok, "detail": detail,
                    "fix": _choose_fix("google", detail, GOOGLE_FIX["users"])})

    email = None
    if ok:
        r = http.get(client.s, f"{BASE}/users", params=params, retries=2)
        email = _first_email(r)
    if email:
        ok, detail = _probe(client.s, f"{BASE}/users/{email}/tokens", {})
        fix = _choose_fix("google", detail, GOOGLE_FIX["tokens"])
    elif results[0]["detail"].startswith("HTTP 401"):
        ok, detail = False, "skipped (credentials were rejected)"
        fix = AUTH_FIX["google"]
    elif not results[0]["ok"]:
        ok, detail = False, "skipped (could not list a user)"
        fix = "This check did not run because listing users failed."
    else:
        ok, detail = False, "skipped (could not list a user)"
        fix = GOOGLE_FIX["tokens"]
    results.append({"check": "Read users' OAuth tokens", "required": True, "ok": ok, "detail": detail, "fix": fix})

    start = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    ok, detail = _probe(client.s, f"{REPORTS}/activity/users/all/applications/token",
                        {"eventName": "activity", "maxResults": 1, "startTime": start})
    results.append({"check": "Read token audit log (--last-used)", "required": False, "ok": ok, "detail": detail,
                    "fix": _choose_fix("google", detail, GOOGLE_FIX["usage"])})
    return results


def check_microsoft(client) -> List[Dict]:
    from .providers.microsoft import GRAPH, GRAPH_BETA

    probes = [
        ("List enterprise apps", True, f"{GRAPH}/servicePrincipals", {"$top": "1", "$select": "id"}, "apps"),
        ("List delegated permission grants", True, f"{GRAPH}/oauth2PermissionGrants", {"$top": "1"}, "grants"),
        ("List users", True, f"{GRAPH}/users", {"$top": "1", "$select": "id"}, "users"),
        ("Read app sign-in activity (--last-used)", False, f"{GRAPH_BETA}/reports/servicePrincipalSignInActivities",
         {"$top": "1"}, "usage"),
    ]
    results = []
    for label, required, url, params, key in probes:
        ok, detail = _probe(client.s, url, params)
        results.append({"check": label, "required": required, "ok": ok, "detail": detail,
                        "fix": _choose_fix("microsoft", detail, MS_FIX[key])})
    return results


def print_results(platform: str, results: List[Dict], color: bool) -> bool:
    green, red, yellow, reset = ("\033[32m", "\033[31m", "\033[33m", "\033[0m") if color else ("", "", "", "")
    print(f"\n{platform}")
    all_required = True
    for r in results:
        if r["ok"]:
            mark = f"{green}PASS{reset}"
        elif r["required"]:
            mark = f"{red}FAIL{reset}"
            all_required = False
        else:
            mark = f"{yellow}SKIP{reset}"
        print(f"  {mark}  {r['check']}" + ("" if r["ok"] else f"  ({r['detail']})"))
        if not r["ok"]:
            print(f"        Fix: {r['fix']}")
    return all_required
