"""Turns grants into apps and apps into findings.

Severity model (kept deliberately simple so admins can reason about it):

* Start from the riskiest scope the app holds:
  critical scope -> high, high scope -> medium, medium scope -> low, otherwise info.
* Raise one level if the grant covers every user (admin/tenant-wide consent)
  or the app acts without a signed-in user (application permissions).
* Everything else (write access, unverified publisher, many users, persistent
  refresh tokens) is listed as a reason but does not change the level.
"""
from __future__ import annotations

from typing import Dict, Iterable, List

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


def evaluate(app: App) -> Finding:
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

    return Finding(app=app, severity=sev, reasons=reasons, risky_scopes=risky)


def audit(grants: Iterable[Grant], include_all: bool = False) -> List[Finding]:
    apps = group_apps(grants)
    if not include_all:
        apps = [a for a in apps if a.ai]
    findings = [evaluate(a) for a in apps]
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), len(f.app.users)), reverse=True)
    return findings
