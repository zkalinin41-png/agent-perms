"""Compare a scan with an earlier report.json to show what changed since then."""
from __future__ import annotations

import json
from typing import Dict, List

from .models import Finding


def load(path: str) -> Dict[tuple, Dict]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("tool") != "agent-perms":
        raise ValueError(f"{path} is not an agent-perms report.json")
    return {(f["platform"], f["app_id"]): f for f in data.get("findings", [])}


def annotate(findings: List[Finding], previous: Dict[tuple, Dict]) -> List[Finding]:
    """Set f.changes and prepend a reason for anything new. Returns the findings that changed."""
    changed = []
    for f in findings:
        old = previous.get((f.app.platform, f.app.app_id))
        changes: List[str] = []
        if old is None:
            changes.append("New since the baseline")
        else:
            new_scopes = [s for s in f.app.scopes if s not in set(old.get("scopes", []))]
            if new_scopes:
                short = [s.replace("https://www.googleapis.com/auth/", "") for s in new_scopes]
                changes.append("New scopes since the baseline: " + ", ".join(short))
            new_users = [u for u in f.app.users if u not in set(old.get("users", []))]
            if new_users:
                changes.append(f"{len(new_users)} new user" + ("" if len(new_users) == 1 else "s") + " since the baseline")
            if f.app.tenant_wide and not old.get("tenant_wide"):
                changes.append("Now covers the whole tenant (was per-user)")
        f.changes = changes
        if changes:
            f.reasons = changes + f.reasons
            changed.append(f)
    return changed
