"""Regression tests for CLI and I/O failures that used to traceback or exit 0."""
import csv
import json
import os
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from agent_perms import http
from agent_perms.check import check_google, check_microsoft
from agent_perms.cli import _guard, main
from agent_perms.html_report import render
from agent_perms.models import Grant
from agent_perms.providers import google, microsoft
from agent_perms.providers.microsoft import GraphClient
from agent_perms.report import markdown
from agent_perms.revoke import commands_for
from agent_perms.rules import evaluate, group_apps

G = "https://www.googleapis.com/auth/"
ROOT = Path(__file__).resolve().parents[1]


def _http(status, text):
    err = requests.HTTPError(str(status))
    err.response = SimpleNamespace(status_code=status, text=text)
    return err


def _raise(exc):
    raise exc


def _exit(argv):
    with pytest.raises(SystemExit) as ei:
        main(argv)
    return ei.value.code


class JSONResp:
    def __init__(self, data, status=200):
        self.status_code = status
        self.ok = status < 400
        self.headers = {}
        self.text = data if isinstance(data, str) else json.dumps(data)
        self._data = data

    def json(self):
        if isinstance(self._data, str):
            raise json.JSONDecodeError("Expecting value", self._data, 0)
        return self._data

    def raise_for_status(self):
        if not self.ok:
            raise requests.HTTPError(response=self)


# --- reported bugs ------------------------------------------------------------------------

@pytest.mark.parametrize("body", ["not json", "", "{}", "[]", "1"])
def test_bad_service_account_key_exits_cleanly(tmp_path, capsys, body):
    pytest.importorskip("google.oauth2.service_account")
    key = tmp_path / "sa-key.json"
    key.write_text(body)
    code = _exit(["scan", "--google-key", str(key), "--google-admin", "admin@example.com", "--no-files"])
    err = capsys.readouterr().err
    assert code == 1
    assert str(key) in err
    assert "Traceback" not in err


def test_missing_service_account_key(tmp_path, capsys):
    missing = tmp_path / "missing.json"
    assert _exit(["scan", "--google-key", str(missing), "--google-admin", "a@b.com", "--no-files"]) == 1
    assert str(missing) in capsys.readouterr().err


@pytest.mark.parametrize("platform,status,snippet,absent", [
    ("google", 401, "401 Unauthorized", "403 Forbidden"),
    ("google", 403, "403 Forbidden", "401 Unauthorized"),
    ("microsoft", 401, "401 Unauthorized", "403 Forbidden"),
    ("microsoft", 403, "403 Forbidden", "401 Unauthorized"),
])
def test_auth_status_is_not_relabeled(platform, status, snippet, absent, capsys):
    with pytest.raises(SystemExit) as ei:
        _guard(platform, lambda: _raise(_http(status, "nope")))
    assert ei.value.code == 1
    err = capsys.readouterr().err
    assert snippet in err
    assert absent not in err
    assert "Traceback" not in err


def test_rate_limit_is_not_described_as_a_permission_error(capsys):
    body = '{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}'
    with pytest.raises(SystemExit) as ei:
        _guard("google", lambda: _raise(_http(403, body)))
    err = capsys.readouterr().err
    assert ei.value.code == 1
    assert "rate-limited" in err
    assert "domain-wide delegation" not in err


def test_scan_401_message_names_401(monkeypatch, capsys):
    monkeypatch.setenv("AGENT_PERMS_GOOGLE_TOKEN", "tok")

    def boom(*_a, **_k):
        raise _http(401, "Invalid Credentials")

    monkeypatch.setattr("agent_perms.providers.google.collect", boom)
    assert _exit(["scan", "--google-token", "tok", "--no-files"]) == 1
    err = capsys.readouterr().err
    assert "401 Unauthorized" in err
    assert "403 Forbidden" not in err
    assert "domain-wide delegation" not in err


@pytest.mark.parametrize("body", ["", "user,clientId,displayText,scopes\n", "user,name\na@x.com,ChatGPT\n"])
def test_empty_csv_exits_1(tmp_path, capsys, body):
    path = tmp_path / "tokens.csv"
    path.write_text(body)
    assert _exit(["scan", "--from-gam-csv", str(path), "--no-files"]) == 1
    err = capsys.readouterr().err
    assert str(path) in err
    assert "No token rows" in err
    assert "Traceback" not in err


def test_readme_has_no_emoji():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "⭐" not in text
    assert re.search(r"[\U0001F300-\U0001FAFF\u2600-\u27BF\u2B50]", text) is None


# --- other I/O paths ----------------------------------------------------------------------

def test_csv_missing_unreadable_and_not_utf8(tmp_path, capsys, monkeypatch):
    missing = tmp_path / "nope.csv"
    assert _exit(["scan", "--from-gam-csv", str(missing), "--no-files"]) == 1
    assert "Could not read" in capsys.readouterr().err

    assert _exit(["scan", "--from-gam-csv", str(tmp_path), "--no-files"]) == 1
    assert "Could not read" in capsys.readouterr().err

    bad = tmp_path / "bad.csv"
    bad.write_bytes(b"\xff\xfe not utf-8")
    assert _exit(["scan", "--from-gam-csv", str(bad), "--no-files"]) == 1
    err = capsys.readouterr().err
    assert str(bad) in err and "Traceback" not in err

    if os.geteuid() != 0:
        locked = tmp_path / "locked.csv"
        locked.write_text("user,clientId,displayText,scopes\na@x.com,c1,ChatGPT,openid\n")
        locked.chmod(0)
        try:
            assert _exit(["scan", "--from-gam-csv", str(locked), "--no-files"]) == 1
        finally:
            locked.chmod(0o644)
        assert "Could not read" in capsys.readouterr().err

    def bad_reader(*_a, **_k):
        raise csv.Error("bad")

    monkeypatch.setattr("agent_perms.importers.csv.DictReader", bad_reader)
    present = tmp_path / "ok.csv"
    present.write_text("user,clientId\n")
    assert _exit(["scan", "--from-gam-csv", str(present), "--no-files"]) == 1
    assert "Could not read" in capsys.readouterr().err


def test_aggregate_csv_without_users_does_not_crash(tmp_path, capsys):
    path = tmp_path / "tokens.csv"
    path.write_text(f"clientId,displayText,users,scopes\nc1,ChatGPT,3,{G}drive\n")
    assert main(["scan", "--from-gam-csv", str(path), "-o", str(tmp_path / "out"), "--no-color"]) == 0
    assert "ChatGPT" in capsys.readouterr().out
    assert not (tmp_path / "out" / "revoke-google.sh").exists()


def test_revoke_skips_google_token_with_no_user():
    grant = Grant("google", "c1", "ChatGPT", [G + "drive"], user=None)
    assert commands_for(evaluate(group_apps([grant])[0])) == []


def test_raw_and_baseline_bad_files(tmp_path, capsys):
    raw = tmp_path / "raw.json"
    raw.write_text("[]")
    assert _exit(["scan", "--from-raw", str(raw), "--no-files"]) == 1
    assert str(raw) in capsys.readouterr().err

    empty = tmp_path / "empty.json"
    empty.write_text("")
    assert _exit(["scan", "--from-raw", str(empty), "--no-files"]) == 1

    missing = tmp_path / "missing.json"
    assert _exit(["scan", "--demo", "--baseline", str(missing), "--no-files"]) == 1
    base = tmp_path / "base.json"
    base.write_text('{"tool":"other"}')
    assert _exit(["scan", "--demo", "--baseline", str(base), "--no-files"]) == 1
    assert "not an agent-perms report.json" in capsys.readouterr().err


def test_catalog_output_and_save_errors(tmp_path, capsys):
    missing = tmp_path / "no-catalog.json"
    assert _exit(["scan", "--demo", "--catalog", str(missing), "--no-files"]) == 1
    assert str(missing) in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert _exit(["scan", "--demo", "--catalog", str(bad), "--no-files"]) == 1

    patterns = tmp_path / "patterns.json"
    patterns.write_text('{"apps":[{"name":"X","patterns":["("]}]}')
    assert _exit(["scan", "--demo", "--catalog", str(patterns), "--no-files"]) == 1
    assert "invalid pattern" in capsys.readouterr().err

    target = tmp_path / "not-a-dir"
    target.write_text("x")
    assert _exit(["scan", "--demo", "-o", str(target), "--no-color"]) == 1
    assert "Could not write reports" in capsys.readouterr().err

    assert _exit(["scan", "--demo", "--save-raw", str(tmp_path), "--no-files"]) == 1
    assert "Could not write" in capsys.readouterr().err


def test_network_and_non_json_api_errors(monkeypatch, capsys):
    monkeypatch.setenv("AGENT_PERMS_GOOGLE_TOKEN", "tok")

    def down(*_a, **_k):
        raise requests.ConnectionError("down")

    monkeypatch.setattr("agent_perms.providers.google.collect", down)
    assert _exit(["scan", "--google-token", "tok", "--no-files"]) == 1
    assert "ConnectionError" in capsys.readouterr().err

    def chunked(*_a, **_k):
        raise requests.exceptions.ChunkedEncodingError("cut")

    monkeypatch.setattr("agent_perms.providers.google.collect", chunked)
    assert _exit(["scan", "--google-token", "tok", "--no-files"]) == 1
    assert "ChunkedEncodingError" in capsys.readouterr().err

    def weird(*_a, **_k):
        raise ValueError("Google returned a non-JSON body from https://admin.googleapis.com/users")

    monkeypatch.setattr("agent_perms.providers.google.collect", weird)
    assert _exit(["scan", "--google-token", "tok", "--no-files"]) == 1
    assert "non-JSON" in capsys.readouterr().err


def test_last_used_401_is_not_a_scope_hint(monkeypatch, capsys):
    monkeypatch.setenv("AGENT_PERMS_GOOGLE_TOKEN", "tok")
    monkeypatch.setattr(
        "agent_perms.providers.google.collect",
        lambda *_a, **_k: [Grant("google", "c1", "ChatGPT", ["openid"], user="a@x.com")],
    )

    def rejected(*_a, **_k):
        raise _http(401, "Invalid Credentials")

    monkeypatch.setattr("agent_perms.providers.google.last_used", rejected)
    assert main(["scan", "--google-token", "tok", "--last-used", "--no-files", "--no-color"]) == 0
    err = capsys.readouterr().err
    assert "401 Unauthorized" in err
    assert "admin.reports.audit.readonly" not in err


def test_microsoft_sign_in_errors(monkeypatch, capsys):
    def post_401(*_a, **_k):
        return JSONResp({"error": "invalid_client"}, status=401)

    monkeypatch.setattr("agent_perms.providers.microsoft.requests.post", post_401)
    with pytest.raises(SystemExit) as ei:
        GraphClient.from_client_secret("contoso.onmicrosoft.com", "cid", "secret")
    assert ei.value.code == 1
    err = capsys.readouterr().err
    assert "HTTP 401" in err and "rejected" in err and "403" not in err

    def post_down(*_a, **_k):
        raise requests.ConnectionError("down")

    monkeypatch.setattr("agent_perms.providers.microsoft.requests.post", post_down)
    with pytest.raises(SystemExit) as ei:
        GraphClient.from_client_secret("contoso.onmicrosoft.com", "cid", "secret")
    assert ei.value.code == 1
    assert "ConnectionError" in capsys.readouterr().err

    def post_html(*_a, **_k):
        return JSONResp("<html>", status=200)

    monkeypatch.setattr("agent_perms.providers.microsoft.requests.post", post_html)
    with pytest.raises(SystemExit) as ei:
        GraphClient.from_client_secret("contoso.onmicrosoft.com", "cid", "secret")
    assert ei.value.code == 1
    assert "non-JSON" in capsys.readouterr().err

    def post_empty(*_a, **_k):
        return JSONResp({}, status=200)

    monkeypatch.setattr("agent_perms.providers.microsoft.requests.post", post_empty)
    with pytest.raises(SystemExit) as ei:
        GraphClient.from_client_secret("contoso.onmicrosoft.com", "cid", "secret")
    assert ei.value.code == 1
    assert "access_token" in capsys.readouterr().err


# --- API shapes, pagination, check --------------------------------------------------------

def test_google_pagination_stops_and_skips_bad_users():
    class Router:
        def __init__(self):
            self.n = 0

        def get(self, url, params=None, timeout=None):
            self.n += 1
            if self.n > 8:
                raise AssertionError("pagination did not stop")
            if url.endswith("/tokens"):
                return JSONResp({"items": [{"clientId": "c1", "displayText": "ChatGPT", "scopes": "openid email"}]})
            if (params or {}).get("pageToken") == "p2":
                return JSONResp({"users": [{"primaryEmail": "b@x.com"}], "nextPageToken": "p2"})
            return JSONResp({"users": [{"primaryEmail": "a@x.com"}, {"name": "skip"}, "nope"], "nextPageToken": "p2"})

    router = Router()
    grants = google.collect(google.GoogleClient(router), workers=1)
    assert router.n == 4
    assert {g.user for g in grants} == {"a@x.com", "b@x.com"}
    assert grants[0].scopes == ["openid", "email"]


def test_google_unexpected_and_non_json_bodies():
    class Users:
        def get(self, url, params=None, timeout=None):
            return JSONResp({"users": "nope"})

    with pytest.raises(ValueError, match="users field"):
        list(google.GoogleClient(Users()).users())

    class Items:
        def get(self, url, params=None, timeout=None):
            return JSONResp({"items": "nope"})

    with pytest.raises(ValueError, match="items field"):
        google.GoogleClient(Items()).tokens("a@x.com")

    class HTML:
        def get(self, url, params=None, timeout=None):
            return JSONResp("<html>")

    with pytest.raises(ValueError, match="non-JSON"):
        list(google.GoogleClient(HTML()).users())


def test_microsoft_pagination_stops_and_rejects_bad_shapes():
    class Loop:
        def __init__(self):
            self.n = 0

        def get(self, url, params=None, timeout=None):
            self.n += 1
            if self.n > 3:
                raise AssertionError("nextLink loop")
            return JSONResp({"value": [{"id": "sp1", "appId": "a"}], "@odata.nextLink": url})

    loop = Loop()
    rows = GraphClient(loop).service_principals()
    assert loop.n == 1 and len(rows) == 1

    class BadValue:
        def get(self, url, params=None, timeout=None):
            return JSONResp({"value": {"id": "sp1"}})

    with pytest.raises(ValueError, match="value field"):
        GraphClient(BadValue()).service_principals()

    class HTML:
        def get(self, url, params=None, timeout=None):
            return JSONResp("<html>")

    with pytest.raises(ValueError, match="non-JSON"):
        GraphClient(HTML()).delegated_grants()


def test_check_maps_401_rate_limit_and_network(monkeypatch):
    real_get = http.get

    def fast_get(*args, **kwargs):
        kwargs.setdefault("sleep", lambda _s: None)
        return real_get(*args, **kwargs)

    monkeypatch.setattr(http, "get", fast_get)

    class S:
        def __init__(self, status, data):
            self.status, self.data = status, data

        def get(self, url, params=None, timeout=None):
            return JSONResp(self.data, status=self.status)

    res = check_google(google.GoogleClient(S(401, {"error": {"message": "Invalid Credentials"}})))
    assert res[0]["detail"].startswith("HTTP 401")
    assert "rejected" in res[0]["fix"]
    assert "user.readonly" not in res[0]["fix"]
    assert res[1]["detail"] == "skipped (credentials were rejected)"
    assert "user.security" not in res[1]["fix"]

    res = check_microsoft(microsoft.GraphClient(S(401, {"error": {"code": "InvalidAuthenticationToken",
                                                                  "message": "Access token has expired."}})))
    assert res[0]["detail"].startswith("HTTP 401")
    assert "rejected" in res[0]["fix"]
    assert "Directory.Read.All" not in res[0]["fix"]

    monkeypatch.setattr(http.time, "sleep", lambda _s: None)
    limited = {"error": {"message": "Rate Limit Exceeded", "errors": [{"reason": "userRateLimitExceeded"}]}}
    res = check_google(google.GoogleClient(S(403, limited)))
    assert "rate limited" in res[0]["detail"]
    assert "rate-limited" in res[0]["fix"]
    assert "user.readonly" not in res[0]["fix"]

    class Down:
        def get(self, url, params=None, timeout=None):
            raise requests.ConnectionError("down")

    res = check_google(google.GoogleClient(Down()))
    assert "network error (ConnectionError)" in res[0]["detail"]
    assert res[1]["detail"].startswith("skipped")


# --- SARIF and baseline removals ----------------------------------------------------------

def test_sarif_stdout_and_file(tmp_path, capsys):
    assert main(["scan", "--demo", "--sarif", "--no-files", "--no-color"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "agent-perms"
    rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert run["results"]
    for result in run["results"]:
        assert result["ruleId"] in rules
        assert "locations" not in result
        assert result["message"]["text"]
    assert any("ChatGPT" in r["message"]["text"] for r in run["results"])

    out = tmp_path / "out"
    assert main(["scan", "--demo", "-o", str(out), "--no-color"]) == 0
    saved = json.loads((out / "report.sarif").read_text())
    assert saved["version"] == "2.1.0"
    assert saved["runs"][0]["results"]


def test_sarif_and_json_together_exit_1(capsys):
    assert _exit(["scan", "--demo", "--json", "--sarif", "--no-files"]) == 1
    assert "only one" in capsys.readouterr().err


def test_baseline_removed_apps(tmp_path, capsys):
    first = tmp_path / "first"
    assert main(["scan", "--demo", "-o", str(first), "--no-color"]) == 0
    capsys.readouterr()
    csv_path = tmp_path / "tokens.csv"
    csv_path.write_text(f"user,clientId,displayText,scopes\na@x.com,new-app,Perplexity,{G}gmail.readonly\n")
    assert main(["scan", "--from-gam-csv", str(csv_path), "--baseline", str(first / "report.json"),
                 "--json", "--no-files", "--no-color"]) == 0
    out, err = capsys.readouterr()
    doc = json.loads(out)
    removed = {r["app_name"] for r in doc["removed"]}
    assert "ChatGPT" in removed and "Perplexity" not in removed
    assert "no longer reported" in err
    text = markdown([], {"generated_at": "t", "platforms": [], "removed": doc["removed"]})
    assert "No longer reported" in text and "ChatGPT" in text
    html = render([], {"generated_at": "t", "platforms": ["google"], "removed": [
        {"app_name": "<b>Gone</b>", "platform": "google", "severity": "high", "app_id": "x"}
    ]})
    assert "&lt;b&gt;Gone&lt;/b&gt;" in html
    assert "<b>Gone</b>" not in html
