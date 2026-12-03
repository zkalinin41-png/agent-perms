"""Made-up sample data so anyone can try the tool without admin access: `agent-perms scan --demo`."""
from __future__ import annotations

from typing import List

from .models import Grant

G = "https://www.googleapis.com/auth/"
BASIC = ["openid", G + "userinfo.email", G + "userinfo.profile"]


def _g(app_id, name, users, scopes):
    return [Grant("google", app_id, name, BASIC + scopes, user=u) for u in users]


def _md(app_id, name, sp, gid, scopes, user=None, publisher=None, verified=True):
    return Grant("microsoft", app_id, name, scopes, user=user, consent="tenant" if user is None else "user",
                 grant_id=gid, sp_id=sp, resource="Microsoft Graph", publisher=publisher, verified_publisher=verified)


def _ma(app_id, name, sp, gid, scope, publisher=None, verified=True):
    return Grant("microsoft", app_id, name, [scope], grant_type="application", consent="app-only",
                 grant_id=gid, sp_id=sp, resource="Microsoft Graph", publisher=publisher, verified_publisher=verified)


def grants() -> List[Grant]:
    team = [f"{n}@example.com" for n in ("ana", "ben", "chen", "dara", "eli", "fay")]
    out: List[Grant] = []
    out += _g("demo-chatgpt.apps.googleusercontent.com", "ChatGPT", team[:5], [G + "drive.readonly"])
    out += _g("demo-claude.apps.googleusercontent.com", "Claude", team[:2], [G + "gmail.readonly", G + "calendar.readonly"])
    out += _g("demo-zapier.apps.googleusercontent.com", "Zapier", ["ops@example.com"], ["https://mail.google.com/", G + "spreadsheets"])
    out += _g("demo-n8n.apps.googleusercontent.com", "n8n workflows", ["dara@example.com"], [G + "drive", G + "gmail.send"])
    out += _g("demo-otter.apps.googleusercontent.com", "Otter.ai", team[2:4], [G + "calendar.events.readonly"])
    out += _g("demo-notes.apps.googleusercontent.com", "Acme Meeting AI", ["fay@example.com"], [G + "calendar", G + "drive.file"])
    out += _g("demo-slack.apps.googleusercontent.com", "Slack", team, [G + "calendar.readonly"])

    out.append(_md("00000000-demo-0000-0000-copilotagent", "Sales Copilot Agent", "sp-copilot", "grant-copilot-all",
                   ["Sites.ReadWrite.All", "Files.ReadWrite.All", "User.Read", "offline_access"], publisher="Contoso"))
    for i, u in enumerate(["ana@contoso.com", "ben@contoso.com"]):
        out.append(_md("00000000-demo-0000-0000-chatgptconn", "ChatGPT", "sp-chatgpt", f"grant-chatgpt-{i}",
                       ["Files.Read.All", "Sites.Read.All", "User.Read", "offline_access"], user=u, publisher="OpenAI"))
    out.append(_md("00000000-demo-0000-0000-readai00000", "Read AI", "sp-readai", "grant-readai-all",
                   ["Calendars.Read", "OnlineMeetingTranscript.Read.All", "User.Read"], publisher="Read AI"))
    out.append(_ma("00000000-demo-0000-0000-n8nselfhost", "n8n", "sp-n8n", "assign-n8n-1", "Mail.ReadWrite",
                   publisher=None, verified=False))
    out.append(_ma("00000000-demo-0000-0000-n8nselfhost", "n8n", "sp-n8n", "assign-n8n-2", "Mail.Send",
                   publisher=None, verified=False))
    out.append(_md("00000000-demo-0000-0000-zapier00000", "Zapier", "sp-zapier", "grant-zapier-0",
                   ["Mail.Send", "Calendars.ReadWrite", "User.Read"], user="ops@contoso.com", publisher="Zapier"))
    out.append(_md("00000000-demo-0000-0000-adobe000000", "Adobe Acrobat", "sp-adobe", "grant-adobe-all",
                   ["Files.ReadWrite.All", "User.Read"], publisher="Adobe"))
    return out


def usage():
    """Sample last-use data (days ago; None = no use recorded) so the demo shows stale-grant findings."""
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    days = {
        ("google", "demo-chatgpt.apps.googleusercontent.com"): 1,
        ("google", "demo-claude.apps.googleusercontent.com"): 3,
        ("google", "demo-zapier.apps.googleusercontent.com"): 140,
        ("google", "demo-n8n.apps.googleusercontent.com"): None,
        ("google", "demo-otter.apps.googleusercontent.com"): 10,
        ("google", "demo-notes.apps.googleusercontent.com"): None,
        ("google", "demo-slack.apps.googleusercontent.com"): 0,
        ("microsoft", "00000000-demo-0000-0000-copilotagent"): 2,
        ("microsoft", "00000000-demo-0000-0000-chatgptconn"): 120,
        ("microsoft", "00000000-demo-0000-0000-readai00000"): 5,
        ("microsoft", "00000000-demo-0000-0000-n8nselfhost"): 1,
        ("microsoft", "00000000-demo-0000-0000-zapier00000"): None,
        ("microsoft", "00000000-demo-0000-0000-adobe000000"): 7,
    }
    return {k: (None if d is None else (now - timedelta(days=d)).isoformat()) for k, d in days.items()}
