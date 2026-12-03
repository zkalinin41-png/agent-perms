import json

from agent_perms import demo
from agent_perms.catalog import match_ai, scope_info
from agent_perms.cli import main
from agent_perms.models import Grant
from agent_perms.revoke import build_plan, commands_for
from agent_perms.rules import audit, evaluate, group_apps

G = "https://www.googleapis.com/auth/"


def test_match_known_apps():
    assert match_ai("x", "ChatGPT")["name"] == "ChatGPT"
    assert match_ai("x", "Claude for Sheets")["vendor"] == "Anthropic"
    assert match_ai("x", "Zapier")["category"] == "automation"
    assert match_ai("x", "n8n workflows")["name"] == "n8n"
    assert match_ai("x", "Otter.ai")["name"] == "Otter.ai"


def test_no_false_positive_on_plain_apps():
    assert match_ai("x", "Slack") is None
    assert match_ai("x", "Harry Potter Fan Club") is None
    assert match_ai("x", "Adobe Acrobat") is None


def test_generic_keyword_match():
    hit = match_ai("x", "Acme Meeting AI")
    assert hit["category"] == "unrecognized-ai"


def test_scope_lookup_short_google_name():
    assert scope_info("google", "drive")["risk"] == "critical"
    assert scope_info("google", G + "drive.file")["risk"] == "low"
    assert scope_info("microsoft", "Nope.Nope")["risk"] == "unknown"


def test_user_grant_with_full_drive_is_high():
    app = group_apps([Grant("google", "c1", "ChatGPT", [G + "drive"], user="a@x.com")])[0]
    assert evaluate(app).severity == "high"


def test_tenant_consent_raises_severity():
    g = Grant("microsoft", "a1", "Some AI agent", ["Sites.ReadWrite.All"], consent="tenant", grant_id="g", sp_id="s")
    assert evaluate(group_apps([g])[0]).severity == "critical"


def test_low_scopes_are_info():
    g = Grant("google", "c1", "Claude", ["openid", "email", G + "drive.file"], user="a@x.com")
    f = evaluate(group_apps([g])[0])
    assert f.severity == "info"
    assert commands_for(f) == []


def test_audit_filters_non_ai_unless_all():
    grants = demo.grants()
    names = {f.app.name for f in audit(grants)}
    assert "Slack" not in names and "Adobe Acrobat" not in names
    assert "Adobe Acrobat" in {f.app.name for f in audit(grants, include_all=True)}


def test_revoke_commands():
    findings = audit(demo.grants())
    plan = build_plan(findings, "medium")
    cmds = [c["command"] for c in plan]
    assert "gam user 'ops@example.com' delete token clientid 'demo-zapier.apps.googleusercontent.com'" in cmds
    assert "Remove-MgServicePrincipalAppRoleAssignment -ServicePrincipalId 'sp-n8n' -AppRoleAssignmentId 'assign-n8n-1'" in cmds
    assert "Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId 'grant-copilot-all'" in cmds
    # low findings get no commands at the default threshold
    assert not any("demo-otter" in c for c in cmds)


def test_shell_quoting():
    g = Grant("google", "id'x", "ChatGPT", [G + "drive"], user="o'brien@x.com")
    cmd = commands_for(evaluate(group_apps([g])[0]))[0]["command"]
    assert cmd == "gam user 'o'\\''brien@x.com' delete token clientid 'id'\\''x'"


def test_cli_demo_writes_files(tmp_path, capsys):
    rc = main(["scan", "--demo", "-o", str(tmp_path), "--no-color", "--fail-on", "critical"])
    assert rc == 2
    data = json.loads((tmp_path / "report.json").read_text())
    assert data["summary"]["critical"] == 2
    assert (tmp_path / "report.md").exists()
    assert (tmp_path / "revoke-google.sh").exists()
    assert (tmp_path / "revoke-m365.ps1").exists()
    assert "Sales Copilot Agent" in capsys.readouterr().out
