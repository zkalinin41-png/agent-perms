"""SARIF 2.1.0 export of findings for CI.

Results describe tenant OAuth grants. They have no source-file locations, because
there is no file in the tenant to point at. Consumers that require a physical
artifact location should use report.json instead.
"""
from __future__ import annotations

from typing import Dict, List

from . import __version__
from .models import Finding

# https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
INFO = "https://github.com/zkalinin41-png/agent-perms"

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings: List[Finding], meta: Dict) -> Dict:
    rules: Dict[str, Dict] = {}
    results = []
    for f in findings:
        level = _LEVEL.get(f.severity, "warning")
        rule_id = f"oauth/{f.app.platform}/{f.severity}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f"{f.app.platform}-{f.severity}-oauth-grant",
                "shortDescription": {"text": f"{f.severity} OAuth grant on {f.app.platform}"},
                "fullDescription": {
                    "text": "An app holds OAuth scopes at this severity in the scanned tenant."
                },
                "defaultConfiguration": {"level": level},
                "helpUri": INFO,
            }
        reasons = "; ".join(f.reasons) if f.reasons else "OAuth grant"
        results.append({
            "ruleId": rule_id,
            "level": level,
            "kind": "fail" if level in ("error", "warning") else "review",
            "message": {"text": f"{f.app.name}: {reasons}"},
            "partialFingerprints": {"app": f"{f.app.platform}/{f.app.app_id}"},
            "properties": {
                "platform": f.app.platform,
                "appId": f.app.app_id,
                "appName": f.app.name,
                "severity": f.severity,
                "tenantWide": f.app.tenant_wide,
                "scopes": f.app.scopes,
                "users": f.app.users,
                "reasons": f.reasons,
            },
        })
    run_props: Dict = {
        "platforms": meta.get("platforms", []),
        "generatedAt": meta.get("generated_at"),
    }
    if "removed" in meta:
        run_props["removed"] = meta["removed"]
    return {
        "version": "2.1.0",
        "$schema": SCHEMA,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "agent-perms",
                    "version": __version__,
                    "informationUri": INFO,
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "properties": run_props,
        }],
    }
