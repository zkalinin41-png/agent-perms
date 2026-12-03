import json
from datetime import datetime, timedelta, timezone

import pytest
import requests

from agent_perms import demo, http
from agent_perms.catalog import ai_catalog, match_ai
from agent_perms.cli import main
from agent_perms.html_report import render
from agent_perms.importers import from_gam_csv, load_raw, save_raw
from agent_perms.models import Grant
from agent_perms.providers import google, microsoft
from agent_perms.rules import audit, evaluate, group_apps

G = "https://www.googleapis.com/auth/"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)

COMMON_APPS = ["Slack", "Zoom", "Dropbox", "DocuSign", "Calendly", "Asana", "Trello", "Miro", "Figma",
               "HubSpot", "Salesforce", "Atlassian", "Notion", "Canva", "Loom", "Mailchimp", "Box", "Okta",
               "1Password", "Lucidchart", "Smartsheet", "monday.com", "ClickUp", "Airtable", "Google Chrome",
               "Microsoft Teams", "Adobe Acrobat Sign", "Jira Cloud", "GitHub", "Webex", "Typeform", "Dialpad"]


@pytest.mark.parametrize("name", COMMON_APPS)
def test_common_non_ai_apps_not_flagged(name):
    assert match_ai("x", name) is None


def test_catalog_entries_are_well_formed():
    cat = ai_catalog()
    assert len(cat["apps"]) >= 80
    for a in cat["apps"]:
        assert a["name"] and a["vendor"] and a["category"] and a["patterns"]


# --- usage / stale grants ---------------------------------------------------------------

def _app(last_used, checked=True):
    app = group_apps([Grant("google", "c1", "ChatGPT", [G + "drive"], user="a@x.com")])[0]
    app.usage_checked = checked
    app.last_used = last_used
    return app


def test_stale_grant_reason():
    f = evaluate(_app((NOW - timedelta(days=120)).isoformat()), stale_days=90, now=NOW)
    assert f.unused_days == 120
    assert any("Last used 120 days ago" in r for r in f.reasons)


def test_never_used_reason():
    f = evaluate(_app(None), stale_days=90, window=180, now=NOW)
    assert f.unused_days == 180
    assert any("No use recorded in the last 180 days" in r for r in f.reasons)


def test_recent_use_has_no_stale_reason():
    f = evaluate(_app((NOW - timedelta(days=2)).isoformat()), now=NOW)
    assert f.unused_days == 2
    assert not any("revoking it is unlikely" in r for r in f.reasons)


def test_usage_not_checked():
    f = evaluate(_app(None, checked=False), now=NOW)
    assert f.unused_days is None


def test_audit_applies_usage_map():
    findings = audit(demo.grants(), usage=demo.usage())
    z = next(f for f in findings if f.app.name == "Zapier" and f.app.platform == "google")
    assert z.unused_days >= 139


# --- importers ---------------------------------------------------------------------------

def test_gam_csv_per_user(tmp_path):
    p = tmp_path / "t.csv"
    p.write_text("user,clientId,displayText,anonymous,nativeApp,scopes\n"
                 f"a@x.com,c1,ChatGPT,False,False,{G}drive openid\n"
                 "b@x.com,c2,Slack,False,False,openid\n")
    grants = from_gam_csv(str(p))
    assert [(g.user, g.app_id, g.scopes) for g in grants] == [
        ("a@x.com", "c1", [G + "drive", "openid"]), ("b@x.com", "c2", ["openid"])]


def test_gam_csv_aggregate(tmp_path):
    p = tmp_path / "t.csv"
    p.write_text("clientId,displayText,anonymous,nativeApp,users,scopes\n"
                 f'c1,Claude,False,False,"a@x.com b@x.com","{G}gmail.readonly,openid"\n'
                 "c2,Zapier,False,False,3,https://mail.google.com/\n")
    grants = from_gam_csv(str(p))
    assert [g.user for g in grants if g.app_id == "c1"] == ["a@x.com", "b@x.com"]
    assert grants[0].scopes == [G + "gmail.readonly", "openid"]
    z = [g for g in grants if g.app_id == "c2"]
    assert len(z) == 1 and z[0].user is None


def test_raw_roundtrip(tmp_path):
    p = tmp_path / "raw.json"
    save_raw(demo.grants(), str(p), ["google", "microsoft"])
    grants, platforms = load_raw(str(p))
    assert platforms == ["google", "microsoft"]
    assert grants == demo.grants()


def test_raw_rejects_other_json(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"hello": 1}))
    with pytest.raises(ValueError):
        load_raw(str(p))


def test_cli_from_gam_csv(tmp_path, capsys):
    p = tmp_path / "t.csv"
    p.write_text("user,clientId,displayText,scopes\n" f"a@x.com,c1,ChatGPT,{G}drive\n")
    assert main(["scan", "--from-gam-csv", str(p), "--no-files", "--no-color"]) == 0
    assert "ChatGPT" in capsys.readouterr().out


# --- HTML -----------------------------------------------------------------------------------

def test_html_escapes_app_names():
    g = Grant("google", "c1", "<script>alert(1)</script> AI", [G + "drive"], user="a@x.com")
    html_out = render(audit([g]), {"generated_at": "now", "platforms": ["google"]})
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;" in html_out


# --- HTTP retries ---------------------------------------------------------------------------

class Resp:
    def __init__(self, status, text="", headers=None):
        self.status_code, self.text, self.headers = status, text, headers or {}


class Seq:
    def __init__(self, items):
        self.items, self.n = list(items), 0

    def get(self, url, params=None, timeout=None):
        self.n += 1
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def test_retries_429_then_succeeds():
    waits = []
    s = Seq([Resp(429, headers={"Retry-After": "3"}), Resp(503), Resp(200)])
    r = http.get(s, "u", sleep=waits.append)
    assert r.status_code == 200 and s.n == 3
    assert waits[0] == 3.0


def test_retries_google_rate_limit_403_but_not_plain_403():
    s = Seq([Resp(403, text='{"reason": "userRateLimitExceeded"}'), Resp(200)])
    assert http.get(s, "u", sleep=lambda _: None).status_code == 200
    s = Seq([Resp(403, text="forbidden")])
    assert http.get(s, "u", sleep=lambda _: None).status_code == 403


def test_retries_connection_errors_then_raises():
    s = Seq([requests.ConnectionError("x")] * 3)
    with pytest.raises(requests.ConnectionError):
        http.get(s, "u", retries=2, sleep=lambda _: None)


# --- provider last-used calls -----------------------------------------------------------------

class FakeJSON:
    def __init__(self, data, status=200):
        self._d, self.status_code, self.ok, self.text, self.headers = data, status, status < 400, "", {}

    def json(self):
        return self._d

    def raise_for_status(self):
        if not self.ok:
            raise requests.HTTPError(response=self)


class Router:
    def __init__(self, fn):
        self.fn, self.calls = fn, []

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, params))
        return self.fn(url, params or {})


def test_google_last_used_uses_token_activity_filter():
    def fn(url, params):
        assert url.endswith("/activity/users/all/applications/token")
        assert params["eventName"] == "activity"
        if params["filters"] == "client_id==c1":
            return FakeJSON({"items": [{"id": {"time": "2026-11-30T10:00:00.000Z"}}]})
        return FakeJSON({})
    out = google.last_used(google.GoogleClient(Router(fn)), ["c1", "c2"], 180)
    assert out == {"c1": "2026-11-30T10:00:00.000Z", "c2": None}


def test_microsoft_last_used_reads_sign_in_activity():
    def fn(url, params):
        assert url == microsoft.GRAPH_BETA + "/reports/servicePrincipalSignInActivities"
        return FakeJSON({"value": [{"appId": "a1", "lastSignInActivity": {"lastSignInDateTime": "2026-11-01T00:00:00Z"}}]})
    out = microsoft.last_used(microsoft.GraphClient(Router(fn)), ["a1", "a2"], 180)
    assert out == {"a1": "2026-11-01T00:00:00Z", "a2": None}
