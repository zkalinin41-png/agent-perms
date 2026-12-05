"""Self-contained HTML report (no external assets, works offline, safe to email)."""
from __future__ import annotations

from collections import Counter
from html import escape
from typing import Dict, List

from . import __version__
from .models import SEVERITIES, Finding
from .revoke import commands_for, severity_rank

PLATFORM = {"google": "Google Workspace", "microsoft": "Microsoft 365"}

CSS = """
:root{--bg:#f7f8fa;--card:#fff;--fg:#1d2433;--muted:#5b6475;--line:#e3e6ec;--code:#f1f3f6;
--critical:#c0262d;--high:#e5533d;--medium:#d99a06;--low:#2f80b7;--info:#7a8394}
@media (prefers-color-scheme:dark){:root{--bg:#0f141c;--card:#171d27;--fg:#e6e9ef;--muted:#9aa3b2;
--line:#2a3240;--code:#1f2632}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 16px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px}
.meta{color:var(--muted);margin:0 0 24px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:28px}.card span{color:var(--muted);text-transform:capitalize}.card span.sev{color:#fff}
.sev{display:inline-block;min-width:74px;text-align:center;padding:2px 8px;border-radius:6px;
font-size:12px;font-weight:700;text-transform:uppercase;color:#fff}
.sev.critical{background:var(--critical)}.sev.high{background:var(--high)}.sev.medium{background:var(--medium)}
.sev.low{background:var(--low)}.sev.info{background:var(--info)}
.tablewrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%}th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);
vertical-align:top}th{font-size:13px;color:var(--muted);font-weight:600}tr:last-child td{border-bottom:0}
code{background:var(--code);padding:1px 5px;border-radius:4px;font-size:13px;word-break:break-all}
td code{white-space:nowrap;word-break:normal;display:inline-block;margin:1px 0}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:10px 0;padding:0 16px}
summary{cursor:pointer;padding:14px 0;font-weight:600;list-style:none}summary::-webkit-details-marker{display:none}
summary .sev{margin-right:10px}details ul{margin:0 0 12px;padding-left:20px}
pre{background:var(--code);padding:12px;border-radius:8px;overflow-x:auto;font-size:13px}
.muted{color:var(--muted)}.notes li{margin:4px 0}
"""


def _who(f: Finding) -> str:
    if any(g.consent == "app-only" for g in f.app.grants):
        return "App-only (all users)"
    if any(g.consent == "tenant" for g in f.app.grants):
        return "All users (admin consent)"
    n = len(f.app.users)
    return f"{n} user" + ("" if n == 1 else "s")


def _last(f: Finding) -> str:
    if f.unused_days is None:
        return "not checked"
    if not f.app.last_used:
        return f"none in {f.unused_days}+ days"
    return f"{f.app.last_used[:10]} ({f.unused_days}d ago)"


def _removed_html(meta: Dict) -> str:
    removed = meta.get("removed") or []
    if not removed:
        return ""
    names = []
    for r in removed[:12]:
        names.append(escape(str(r.get("app_name") or r.get("app_id") or "").replace("\n", " ")))
    shown = ", ".join(names)
    if len(removed) > 12:
        shown += f" and {len(removed) - 12} more"
    return f"<p class='meta'>No longer reported since the baseline: {shown}.</p>"


def render(findings: List[Finding], meta: Dict, min_severity: str = "medium") -> str:
    counts = Counter(f.severity for f in findings)
    h: List[str] = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>AI agent permission audit</title>", f"<style>{CSS}</style></head><body><main>",
        "<h1>AI agent permission audit</h1>",
        f"<p class='meta'>Generated {escape(str(meta.get('generated_at')))} by agent-perms {__version__}. "
        f"Platforms: {escape(', '.join(meta.get('platforms', [])) or 'none')}.</p>",
        _removed_html(meta),
        "<div class='cards'>",
        f"<div class='card'><b>{len(findings)}</b><span>apps</span></div>",
    ]
    for s in reversed(SEVERITIES):
        if counts[s]:
            h.append(f"<div class='card'><b>{counts[s]}</b><span class='sev {s}'>{s}</span></div>")
    h.append("</div>")

    h += ["<h2>Summary</h2><div class='tablewrap'><table><thead><tr>",
          "<th>Severity</th><th>App</th><th>Platform</th><th>Type</th><th>Who</th><th>Last used</th>"
          "<th>Riskiest scopes</th></tr></thead><tbody>"]
    for i, f in enumerate(findings):
        kind = f.app.ai["category"] if f.app.ai else "app"
        top = " ".join(f"<code>{escape(r['short'])}</code>" for r in f.risky_scopes[:3]) or "<span class='muted'>none</span>"
        h.append(f"<tr><td><span class='sev {f.severity}'>{f.severity}</span></td>"
                 f"<td><a href='#app-{i}'>{escape(f.app.name)}</a></td><td>{PLATFORM[f.app.platform]}</td>"
                 f"<td>{escape(kind)}</td><td>{escape(_who(f))}</td><td>{escape(_last(f))}</td><td>{top}</td></tr>")
    h.append("</tbody></table></div>")

    h.append("<h2>Details</h2>")
    for i, f in enumerate(findings):
        h.append(f"<details id='app-{i}'{' open' if severity_rank(f.severity) >= severity_rank('high') else ''}>"
                 f"<summary><span class='sev {f.severity}'>{f.severity}</span>{escape(f.app.name)} "
                 f"<span class='muted'>· {PLATFORM[f.app.platform]} · {escape(_who(f))}</span></summary>")
        h.append(f"<p class='muted'>App ID <code>{escape(f.app.app_id)}</code>")
        if f.app.ai:
            h.append(f" · identified as {escape(f.app.ai['name'])} ({escape(f.app.ai['category'])})")
        h.append("</p>")
        if f.reasons:
            h.append("<ul>" + "".join(f"<li>{escape(r)}</li>" for r in f.reasons) + "</ul>")
        if f.app.users:
            shown = ", ".join(f.app.users[:20]) + (f" and {len(f.app.users) - 20} more" if len(f.app.users) > 20 else "")
            h.append(f"<p><b>Users:</b> {escape(shown)}</p>")
        if f.risky_scopes:
            h.append("<div class='tablewrap'><table><thead><tr><th>Scope</th><th>Risk</th><th>What it allows</th>"
                     "<th>Narrower option</th></tr></thead><tbody>")
            for r in f.risky_scopes:
                sug = r.get("suggest") or ""
                sug = f"<code>{escape(sug.replace('https://www.googleapis.com/auth/', ''))}</code>" if sug else ""
                h.append(f"<tr><td><code>{escape(r['short'])}</code></td><td>{escape(r['risk'])}</td>"
                         f"<td>{escape(r['description'])}</td><td>{sug}</td></tr>")
            h.append("</tbody></table></div>")
        cmds = commands_for(f) if severity_rank(f.severity) >= severity_rank(min_severity) else []
        if cmds:
            h.append("<p><b>Revoke</b> (review before running):</p><pre>"
                     + escape("\n".join(c["command"] for c in cmds)) + "</pre>")
        h.append("<p></p></details>")

    h += ["<h2>Notes</h2><ul class='notes'>",
          "<li>Revoking a grant does not stop a user from connecting the app again. Block the app in the Google "
          "Admin console (API controls) or restrict user consent / disable the enterprise app in Entra ID.</li>",
          "<li>Microsoft 365 Copilot and Gemini are first-party and never appear as OAuth grants.</li>",
          "<li>This report lists users and the apps they connected. Share it carefully.</li>",
          "</ul></main></body></html>"]
    return "\n".join(h)
