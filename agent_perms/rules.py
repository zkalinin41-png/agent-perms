"""Turns grants into apps and apps into findings.

Severity model (kept deliberately simple so admins can reason about it):

* Start from the riskiest scope the app holds:
  critical scope -> high, high scope -> medium, medium scope -> low, otherwise info.
* Raise one level if the grant covers every user (admin/tenant-wide consent)
  or the app acts without a signed-in user (application permissions).
* Everything else (write access, unverified publisher, many users, persistent
  refresh tokens, no recent use) is listed as a reason but does not change the level.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

from .catalog import match_ai, max_risk, scope_info, short_scope
from .models import SEVERITIES, App, Finding, Grant

BASE = {"critical": "high", "high": "medium", "medium": "low", "unknown": "low", "low": "info"}
MANY_USERS = 5


def group_apps(grants: Iterable[Grant]) -> List[App]:
    apps: Dict[tuple, App] = {}
    for g in grants:
        key = (g.platform, g.app_id)
        app = apps.get(key)
        if app is None:
            app = apps[key] = App(platform=g.platform, app_id=g.app_id, name=g.app_name)
            app.ai = match_ai(g.app_id, g.app_name, g.publisher)
        app.grants.append(g)
    return list(apps.values())


def _bump(sev: str) -> str:
    return SEVERITIES[min(SEVERITIES.index(sev) + 1, len(SEVERITIES) - 1)]


def _parse_time(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def usage_days(app: App, window: int, now: Optional[datetime] = None) -> Optional[int]:
    """Days since last use; `window` if usage was checked and nothing was seen; None if not checked."""
    if not app.usage_checked:
        return None
    if not app.last_used:
        return window
    now = now or datetime.now(timezone.utc)
    return max(0, (now - _parse_time(app.last_used)).days)


def evaluate(app: App, stale_days: int = 90, window: int = 180, now: Optional[datetime] = None) -> Finding:
    risky = []
    for s in app.scopes:
        info = scope_info(app.platform, s)
        if info["risk"] in ("medium", "high", "critical", "unknown"):
            risky.append({
                "scope": s,
                "short": short_scope(s),
                "risk": info["risk"],
                "write": info.get("write"),
                "description": info["description"],
                "suggest": info.get("suggest"),
            })
    order = ["unknown", "medium", "high", "critical"]
    risky.sort(key=lambda r: order.index(r["risk"]), reverse=True)

    top = max_risk([r["risk"] for r in risky])
    sev = BASE[top]
    reasons: List[str] = []

    crit = [r["short"] for r in risky if r["risk"] == "critical"]
    high = [r["short"] for r in risky if r["risk"] == "high"]
    if crit:
        reasons.append("Full control of a data store: " + ", ".join(crit))
    if high:
        reasons.append("Broad read or send-as access: " + ", ".join(high))
    writes = [r["short"] for r in risky if r["write"] and r["risk"] in ("high", "critical")]
    if writes:
        reasons.append("Can change or delete data (" + ", ".join(writes) + "); most AI assistants only need read access")

    if any(g.consent == "tenant" for g in app.grants):
        reasons.append("Admin consent covers every user in the tenant")
        sev = _bump(sev) if top in ("high", "critical") else sev
    if any(g.consent == "app-only" for g in app.grants):
        reasons.append("Application permissions: acts with no signed-in user, across all users")
        sev = _bump(sev) if top in ("medium", "high", "critical") else sev

    if len(app.users) >= MANY_USERS:
        reasons.append(f"Granted by {len(app.users)} users")
    if any(g.verified_publisher is False for g in app.grants):
        reasons.append("Publisher is not verified")
    if "offline_access" in app.scopes and top in ("high", "critical"):
        reasons.append("Holds refresh tokens (offline_access), so access persists after sign-out")
    if app.ai and app.ai.get("category") == "unrecognized-ai":
        reasons.append("Looks like an AI app but is not in the catalog; review it")
        if sev == "info":
            sev = "low"

    unused = usage_days(app, window, now)
    if unused is not None and unused >= stale_days:
        if app.last_used:
            reasons.append(f"Last used {unused} days ago: revoking it is unlikely to break anything")
        else:
            reasons.append(f"No use recorded in the last {window} days: revoking it is unlikely to break anything")

    return Finding(app=app, severity=sev, reasons=reasons, risky_scopes=risky, unused_days=unused)


def audit(grants: Iterable[Grant], include_all: bool = False,
          usage: Optional[Dict[tuple, Optional[str]]] = None,
          stale_days: int = 90, window: int = 180, now: Optional[datetime] = None) -> List[Finding]:
    """usage maps (platform, app_id) -> last-use ISO time or None; apps missing from it are 'not checked'."""
    apps = group_apps(grants)
    if not include_all:
        apps = [a for a in apps if a.ai]
    for a in apps:
        if usage is not None and (a.platform, a.app_id) in usage:
            a.usage_checked = True
            a.last_used = usage[(a.platform, a.app_id)]
    findings = [evaluate(a, stale_days, window, now) for a in apps]
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), len(f.app.users)), reverse=True)
    return findings
