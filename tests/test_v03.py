import json

import pytest
import requests

from agent_perms import baseline, demo
from agent_perms.check import check_google, check_microsoft, print_results
from agent_perms.cli import main
from agent_perms.models import Grant
from agent_perms.providers import google, microsoft
from agent_perms.rules import audit

G = "https://www.googleapis.com/auth/"


class R:
    def __init__(self, status, data=None):
        self.status_code, self._d, self.headers = status, data or {}, {}
        self.text = json.dumps(self._d)

    def json(self):
        return self._d


class S:
    def __init__(self, fn):
        self.fn = fn

    def get(self, url, params=None, timeout=None):
        return self.fn(url, params or {})


def test_check_google_reports_missing_token_scope():
    def fn(url, params):
        if url.endswith("/users"):
            return R(200, {"users": [{"primaryEmail": "a@x.com"}]})
        if url.endswith("/tokens"):
            return R(403, {"error": {"message": "Not Authorized to access this resource/api"}})
        return R(200, {})
    res = check_google(google.GoogleClient(S(fn)))
    assert [r["ok"] for r in res] == [True, False, True]
    assert "403" in res[1]["detail"] and "user.security" in res[1]["fix"]
    assert print_results("Google", res, color=False) is False


def test_check_microsoft_optional_failure_still_ready(capsys):
    def fn(url, params):
        if "servicePrincipalSignInActivities" in url:
            return R(403, {"error": {"message": "Insufficient privileges"}})
        return R(200, {"value": []})
    res = check_microsoft(microsoft.GraphClient(S(fn)))
    assert [r["ok"] for r in res] == [True, True, True, False]
    assert print_results("M365", res, color=False) is True
    out = capsys.readouterr().out
    assert "SKIP" in out and "AuditLog.Read.All" in out


def test_baseline_marks_new_apps_scopes_and_users(tmp_path):
    first = audit(demo.grants())
    from agent_perms.report import to_dict
    p = tmp_path / "old.json"
    p.write_text(json.dumps(to_dict(first, {"generated_at": "t", "platforms": []})))

    grants = demo.grants() + [
        Grant("google", "demo-claude.apps.googleusercontent.com", "Claude", [G + "drive"], user="zed@example.com"),
        Grant("google", "new-perplexity", "Perplexity", [G + "gmail.readonly"], user="ana@example.com"),
    ]
    findings = audit(grants)
    changed = baseline.annotate(findings, baseline.load(str(p)))
    names = {f.app.name for f in changed}
    assert names == {"Claude", "Perplexity"}
    claude = next(f for f in changed if f.app.name == "Claude")
    assert "New scopes since the baseline: drive" in claude.changes
    assert "1 new user since the baseline" in claude.changes
    perp = next(f for f in changed if f.app.name == "Perplexity")
    assert perp.changes == ["New since the baseline"]
    assert perp.reasons[0] == "New since the baseline"


def test_cli_only_new(tmp_path, capsys):
    out1 = tmp_path / "r1"
    assert main(["scan", "--demo", "-o", str(out1), "--no-color"]) == 0
    capsys.readouterr()
    rc = main(["scan", "--demo", "--baseline", str(out1 / "report.json"), "--only-new", "--no-files",
               "--no-color", "--fail-on", "low"])
    assert rc == 0  # nothing new, so nothing fails
    assert "No AI apps" in capsys.readouterr().out


def test_check_requires_credentials(monkeypatch, capsys):
    monkeypatch.delenv("AGENT_PERMS_MS_TOKEN", raising=False)
    monkeypatch.delenv("AGENT_PERMS_GOOGLE_TOKEN", raising=False)
    with pytest.raises(SystemExit) as ei:
        main(["check"])
    assert ei.value.code == 1
    assert "credentials" in capsys.readouterr().err
