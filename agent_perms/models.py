"""Core data types shared by providers, rules and reports."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass
class Grant:
    """One OAuth grant: an app holding scopes on behalf of a user (or the whole tenant)."""

    platform: str  # "google" | "microsoft"
    app_id: str  # Google OAuth client ID, or Entra appId
    app_name: str
    scopes: List[str]
    user: Optional[str] = None  # email/UPN; None means tenant-wide or app-only
    grant_type: str = "delegated"  # "delegated" | "application"
    consent: str = "user"  # "user" | "tenant" (admin consented for all users) | "app-only"
    grant_id: Optional[str] = None  # oauth2PermissionGrant id or appRoleAssignment id (Microsoft)
    sp_id: Optional[str] = None  # service principal object id (Microsoft)
    resource: Optional[str] = None  # resource API name, e.g. "Microsoft Graph"
    publisher: Optional[str] = None
    verified_publisher: Optional[bool] = None


@dataclass
class App:
    """All grants held by one app on one platform."""

    platform: str
    app_id: str
    name: str
    grants: List[Grant] = field(default_factory=list)
    ai: Optional[Dict] = None  # catalog match: {"name","vendor","category","match"}
    usage_checked: bool = False  # True when last-use data was fetched for this app
    last_used: Optional[str] = None  # ISO timestamp of the most recent use seen, if any

    @property
    def scopes(self) -> List[str]:
        seen: Dict[str, None] = {}
        for g in self.grants:
            for s in g.scopes:
                seen.setdefault(s, None)
        return list(seen)

    @property
    def users(self) -> List[str]:
        return sorted({g.user for g in self.grants if g.user})

    @property
    def tenant_wide(self) -> bool:
        return any(g.consent in ("tenant", "app-only") for g in self.grants)


@dataclass
class Finding:
    app: App
    severity: str
    reasons: List[str]
    risky_scopes: List[Dict]  # [{"scope","risk","description","suggest"}]
    unused_days: Optional[int] = None  # days since last use, or the lookback window if never seen
    changes: Optional[List[str]] = None  # set when compared with a baseline; [] means unchanged
