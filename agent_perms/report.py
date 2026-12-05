"""Console, Markdown and JSON output."""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from collections import Counter
from typing import Dict, List

from . import __version__
from .models import SEVERITIES, Finding
from .revoke import commands_for, severity_rank
from .sarif import to_sarif

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"
PLATFORM = {"google": "Google", "microsoft": "M365"}


def _who(f: Finding) -> str:
    if any(g.consent == "app-only" for g in f.app.grants):
        return "app-only (all users)"
    if any(g.consent == "tenant" for g in f.app.grants):
        return "all users (admin consent)"
    n = len(f.app.users)
    return f"{n} user" + ("" if n == 1 else "s")


def _last_short(f: Finding) -> str:
    if f.unused_days is None:
        return ""
    if not f.app.last_used:
        return ", unused"
    return f", used {f.unused_days}d ago"


def last_used_text(f: Finding) -> str:
    if f.unused_days is None:
        return "not checked"
    if not f.app.last_used:
        return f"none in {f.unused_days}+ days"
    return f"{f.app.last_used[:10]} ({f.unused_days} days ago)"


def console(findings: List[Finding], stream=None, color: bool = None) -> None:
    stream = stream or sys.stdout
    if color is None:
        color = stream.isatty() and not os.environ.get("NO_COLOR")
    paint = (lambda sev, t: f"{COLORS[sev]}{t}{RESET}") if color else (lambda sev, t: t)
    if not findings:
        print("No AI apps or agents found with OAuth access. Use --all-apps to list every third-party app.", file=stream)
        return
    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts[s])
    print(f"\nFound {len(findings)} AI apps and agents with OAuth access ({summary})\n", file=stream)
    for f in findings:
        sev = paint(f.severity, f" {f.severity.upper():8} ")
        kind = f.app.ai["category"] if f.app.ai else "app"
        print(f"{sev} {f.app.name}  [{PLATFORM[f.app.platform]}, {kind}, {_who(f)}{_last_short(f)}]", file=stream)
        for r in f.reasons:
            print(f"           - {r}", file=stream)
    print("", file=stream)


def to_dict(findings: List[Finding], meta: Dict) -> Dict:
    doc = {
        "tool": "agent-perms",
        "version": __version__,
        "generated_at": meta.get("generated_at"),
        "platforms": meta.get("platforms", []),
        "summary": dict(Counter(f.severity for f in findings)),
        "findings": [
            {
                "severity": f.severity,
                "platform": f.app.platform,
                "app_name": f.app.name,
                "app_id": f.app.app_id,
                "ai": f.app.ai,
                "users": f.app.users,
                "tenant_wide": f.app.tenant_wide,
                "last_used": f.app.last_used,
                "unused_days": f.unused_days,
                "changes": f.changes,
                "scopes": f.app.scopes,
                "risky_scopes": f.risky_scopes,
                "reasons": f.reasons,
                "revoke": commands_for(f),
            }
            for f in findings
        ],
    }
    if "removed" in meta:
        doc["removed"] = meta["removed"]
    return doc


def markdown(findings: List[Finding], meta: Dict, min_severity: str = "medium") -> str:
    now = meta.get("generated_at")
    counts = Counter(f.severity for f in findings)
    out = [
        "# AI agent permission audit",
        "",
        f"Generated {now} by agent-perms {__version__}. Platforms: {', '.join(meta.get('platforms', [])) or 'none'}.",
        "",
        "| Severity | Apps |",
        "|---|---|",
    ]
    for s in reversed(SEVERITIES):
        if counts[s]:
            out.append(f"| {s} | {counts[s]} |")
    out += ["", "## Summary", "", "| Severity | App | Platform | Type | Who | Riskiest scopes |", "|---|---|---|---|---|---|"]
    for f in findings:
        top = ", ".join(f"`{r['short']}`" for r in f.risky_scopes[:3]) or "none"
        kind = f.app.ai["category"] if f.app.ai else "app"
        out.append(f"| **{f.severity}** | {f.app.name} | {PLATFORM[f.app.platform]} | {kind} | {_who(f)} | {top} |")

    out += ["", "## Details", ""]
    for f in findings:
        out.append(f"### {f.app.name} ({f.severity})")
        out.append("")
        out.append(f"- Platform: {PLATFORM[f.app.platform]}, app ID `{f.app.app_id}`")
        if f.app.ai:
            out.append(f"- Identified as: {f.app.ai['name']} ({f.app.ai['category']}, matched by {f.app.ai['match']})")
        out.append(f"- Who: {_who(f)}")
        if f.unused_days is not None:
            out.append(f"- Last used: {last_used_text(f)}")
        if f.app.users:
            shown = ", ".join(f.app.users[:10]) + (f" and {len(f.app.users) - 10} more" if len(f.app.users) > 10 else "")
            out.append(f"- Users: {shown}")
        for r in f.reasons:
            out.append(f"- {r}")
        if f.risky_scopes:
            out += ["", "| Scope | Risk | What it allows | Narrower option |", "|---|---|---|---|"]
            for r in f.risky_scopes:
                sug = f"`{r['suggest'].replace('https://www.googleapis.com/auth/', '')}`" if r.get("suggest") else ""
                out.append(f"| `{r['short']}` | {r['risk']} | {r['description']} | {sug} |")
        cmds = commands_for(f) if severity_rank(f.severity) >= severity_rank(min_severity) else []
        if cmds:
            lang = "powershell" if f.app.platform == "microsoft" else "bash"
            out += ["", "Revoke:", "", f"```{lang}"]
            out += [c["command"] for c in cmds]
            out.append("```")
        out.append("")
    removed = meta.get("removed") or []
    if removed:
        out += ["## No longer reported", ""]
        for r in removed:
            name = str(r.get("app_name") or r.get("app_id") or "").replace("\n", " ")
            out.append(f"- {name} ({r.get('platform')}, was {r.get('severity')})")
        out.append("")
    out += [
        "## Notes",
        "",
        "- Revoking a grant does not stop a user from connecting the app again. Block the app in the",
        "  Google Admin console (API controls) or disable user consent / the enterprise app in Entra ID.",
        "- Microsoft 365 Copilot and Gemini are first-party and do not appear as OAuth grants. Their",
        "  access follows the user's own permissions and is controlled through licensing and admin policies.",
        "",
    ]
    return "\n".join(out)


def write_all(findings: List[Finding], meta: Dict, out_dir: str, plan: List[Dict], min_severity: str) -> List[str]:
    from .revoke import google_script, microsoft_script

    os.makedirs(out_dir, exist_ok=True)
    written = []

    def w(name: str, text: str, mode: int = 0o644) -> None:
        path = os.path.join(out_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(path, mode)
        written.append(path)

    w("report.md", markdown(findings, meta, min_severity))
    w("report.json", json.dumps(to_dict(findings, meta), indent=2) + "\n")
    w("report.sarif", json.dumps(to_sarif(findings, meta), indent=2) + "\n")
    from .html_report import render
    w("report.html", render(findings, meta, min_severity))
    if any(c["platform"] == "google" for c in plan):
        w("revoke-google.sh", google_script(plan), 0o755)
    if any(c["platform"] == "microsoft" for c in plan):
        w("revoke-m365.ps1", microsoft_script(plan))
    return written


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()
