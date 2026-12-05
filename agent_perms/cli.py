"""Command-line entry point."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from typing import Dict, List, Optional

import requests

from . import __version__, http
from .catalog import ai_catalog, load_extra_catalog
from .errors import fail
from .models import SEVERITIES, Grant, severity_rank
from .report import console, now_iso, to_dict, write_all
from .revoke import build_plan
from .rules import audit
from .sarif import to_sarif

HELP_401 = {
    "google": ("Google returned 401 Unauthorized. The access token is missing, expired, or not valid "
               "for the Admin SDK. Refresh the token, or check the service account key and --google-admin. "
               "This is not a missing-permission error."),
    "microsoft": ("Microsoft Graph returned 401 Unauthorized. The access token is missing, expired, or was "
                  "issued for a different resource. Request a new token for https://graph.microsoft.com "
                  "(for example: az account get-access-token --resource-type ms-graph). "
                  "This is not a missing-permission error."),
}

HELP_403 = {
    "google": ("Google returned 403 Forbidden. The service account needs domain-wide delegation for "
               "admin.directory.user.readonly and admin.directory.user.security, and --google-admin "
               "must be an admin who can manage user security."),
    "microsoft": ("Microsoft Graph returned 403 Forbidden. The app or token needs Directory.Read.All "
                  "(or Application.Read.All + DelegatedPermissionGrant.Read.All + User.ReadBasic.All)."),
}


USAGE_HELP = {
    "google": "Add https://www.googleapis.com/auth/admin.reports.audit.readonly to the domain-wide delegation.",
    "microsoft": "The token needs AuditLog.Read.All (and Reports Reader or Security Reader for a signed-in user).",
}


def _log(msg: str) -> None:
    print(f"  {msg}", file=sys.stderr)


def build_clients(args, usage: bool = False) -> Dict[str, object]:
    """Create API clients from command-line options and environment variables."""
    clients: Dict[str, object] = {}
    g_token = args.google_token or os.environ.get("AGENT_PERMS_GOOGLE_TOKEN")
    if args.google_key or g_token:
        from .providers import google
        if g_token:
            clients["google"] = google.GoogleClient.from_token(g_token)
        else:
            if not args.google_admin:
                fail("--google-key needs --google-admin (an admin email to impersonate)")
            if not os.path.isfile(args.google_key):
                fail(f"Service account key not found: {args.google_key}")
            clients["google"] = google.GoogleClient.from_service_account(args.google_key, args.google_admin, usage=usage)

    m_token = args.ms_token or os.environ.get("AGENT_PERMS_MS_TOKEN")
    m_secret = args.ms_client_secret or os.environ.get("AGENT_PERMS_MS_CLIENT_SECRET")
    if args.ms_tenant or m_token:
        from .providers import microsoft
        if m_token:
            clients["microsoft"] = microsoft.GraphClient.from_token(m_token)
        else:
            if not (args.ms_client_id and m_secret):
                fail("--ms-tenant needs --ms-client-id and a secret (--ms-client-secret or AGENT_PERMS_MS_CLIENT_SECRET)")
            clients["microsoft"] = microsoft.GraphClient.from_client_secret(args.ms_tenant, args.ms_client_id, m_secret)
    return clients


def _collect(args):
    """Returns (grants, platforms, clients) where clients maps platform -> live API client."""
    from .importers import from_gam_csv, load_raw

    grants: List[Grant] = []
    platforms: List[str] = []

    if args.demo:
        from . import demo
        return demo.grants(), ["google (demo)", "microsoft (demo)"], {}
    if args.from_raw:
        try:
            g, p = load_raw(args.from_raw)
        except (OSError, ValueError) as e:
            fail(f"Could not read {args.from_raw}: {e}")
        grants += g
        platforms += [f"{x} (from {os.path.basename(args.from_raw)})" for x in p]
    if args.from_gam_csv:
        try:
            parsed = from_gam_csv(args.from_gam_csv)
        except (OSError, csv.Error, ValueError) as e:
            fail(f"Could not read {args.from_gam_csv}: {e}")
        if not parsed:
            fail(f"No token rows in {args.from_gam_csv}. Expected a GAM `gam all users print tokens` CSV "
                 "with a clientId column and at least one data row. Exit code 1.")
        grants += parsed
        platforms.append("google (GAM CSV)")

    clients = build_clients(args, usage=getattr(args, "last_used", False))
    if "google" in clients:
        from .providers import google
        _log("google: listing users and their OAuth tokens")
        grants += _guard("google", lambda: google.collect(clients["google"], args.google_domain, _log, args.workers))
        platforms.append("google")
    if "microsoft" in clients:
        from .providers import microsoft
        _log("microsoft: listing enterprise apps and permission grants")
        grants += _guard("microsoft", lambda: microsoft.collect(clients["microsoft"], _log, args.workers))
        platforms.append("microsoft")

    if not platforms:
        fail("Nothing to scan. Pass Google or Microsoft credentials, --from-gam-csv, --from-raw, or try --demo. "
             "See `agent-perms scan --help`.")
    return grants, platforms, clients


def _http_detail(e: requests.HTTPError) -> str:
    resp = e.response
    if resp is None or getattr(resp, "status_code", None) is None:
        return ""
    body = (getattr(resp, "text", "") or "")[:300]
    return f"\n({resp.status_code}: {body})"


def _guard(platform: str, fn):
    try:
        return fn()
    except requests.HTTPError as e:
        resp = e.response
        code = resp.status_code if resp is not None else None
        detail = _http_detail(e)
        if http.is_rate_limited(resp):
            fail(f"{platform}: still rate-limited after retries (HTTP {code}). "
                 f"Wait and run the scan again, or lower --workers.{detail}")
        if code == 401:
            fail(f"{HELP_401[platform]}{detail}")
        if code == 403:
            fail(f"{HELP_403[platform]}{detail}")
        fail(f"{platform}: API error {code}: {e}")
    except requests.RequestException as e:
        fail(f"{platform}: could not reach the API ({e.__class__.__name__}). Check your network or proxy.")
    except ValueError as e:
        fail(f"{platform}: {e}")


def _usage(args, grants: List[Grant], clients) -> Optional[Dict[tuple, Optional[str]]]:
    """Look up last use for the apps that will be reported. Failures warn and continue."""
    if args.demo:
        from . import demo
        return demo.usage()
    if not args.last_used or not clients:
        return None
    from .rules import group_apps
    apps = [a for a in group_apps(grants) if args.all_apps or a.ai]
    usage: Dict[tuple, Optional[str]] = {}
    for platform, client in clients.items():
        ids = sorted({a.app_id for a in apps if a.platform == platform})
        if not ids:
            continue
        if platform == "google":
            from .providers.google import last_used
        else:
            from .providers.microsoft import last_used
        _log(f"{platform}: looking up last use for {len(ids)} apps")
        try:
            for app_id, ts in last_used(client, ids, args.lookback_days, _log).items():
                usage[(platform, app_id)] = ts
        except requests.HTTPError as e:
            resp = e.response
            code = resp.status_code if resp is not None else "?"
            if http.is_rate_limited(resp):
                _log(f"{platform}: skipped last-use lookup (HTTP {code}, rate limited).")
            elif code == 401:
                _log(f"{platform}: skipped last-use lookup (401 Unauthorized). The access token was rejected.")
            elif code == 403:
                _log(f"{platform}: skipped last-use lookup (403 Forbidden). {USAGE_HELP[platform]}")
            else:
                _log(f"{platform}: skipped last-use lookup (HTTP {code}).")
        except requests.RequestException as e:
            _log(f"{platform}: skipped last-use lookup ({e.__class__.__name__}).")
        except ValueError as e:
            _log(f"{platform}: skipped last-use lookup ({e}).")
    return usage


def cmd_scan(args) -> int:
    if args.json and args.sarif:
        fail("Pass only one of --json or --sarif.")
    if args.catalog:
        try:
            load_extra_catalog(args.catalog)
        except ValueError as e:
            fail(str(e))
    grants, platforms, clients = _collect(args)
    if args.save_raw:
        from .importers import save_raw
        try:
            save_raw(grants, args.save_raw, [p for p in platforms if " " not in p] or platforms)
        except OSError as e:
            fail(f"Could not write {args.save_raw}: {e}")
        _log(f"saved {len(grants)} raw grants to {args.save_raw}")
    usage = _usage(args, grants, clients)
    findings = audit(grants, include_all=args.all_apps, usage=usage,
                     stale_days=args.stale_days, window=args.lookback_days)
    meta = {"generated_at": now_iso(), "platforms": platforms}
    if args.baseline:
        from . import baseline
        try:
            previous = baseline.load(args.baseline)
        except (OSError, ValueError) as e:
            fail(f"Could not read baseline {args.baseline}: {e}")
        changed = baseline.annotate(findings, previous)
        gone = baseline.removed(findings, previous)
        _log(f"baseline: {len(changed)} of {len(findings)} apps are new or changed since {args.baseline}")
        if gone:
            _log(f"baseline: {len(gone)} apps from the baseline are no longer reported")
        meta["baseline"] = args.baseline
        meta["removed"] = gone
        if args.only_new:
            findings = changed

    if args.json:
        json.dump(to_dict(findings, meta), sys.stdout, indent=2)
        print()
    elif args.sarif:
        json.dump(to_sarif(findings, meta), sys.stdout, indent=2)
        print()
    else:
        console(findings, color=False if args.no_color else None)

    if not args.no_files:
        plan = build_plan(findings, args.revoke_min)
        try:
            paths = write_all(findings, meta, args.output, plan, args.revoke_min)
        except OSError as e:
            fail(f"Could not write reports to {args.output}: {e}")
        if not args.json:
            print("Wrote " + ", ".join(paths), file=sys.stderr)
            if plan:
                print(f"{len(plan)} revoke commands generated for {args.revoke_min}+ findings. "
                      "Nothing was changed; review the scripts before running them.", file=sys.stderr)

    if args.fail_on and any(severity_rank(f.severity) >= severity_rank(args.fail_on) for f in findings):
        return 2
    return 0


def cmd_check(args) -> int:
    from .check import check_google, check_microsoft, print_results

    clients = build_clients(args, usage=True)
    if not clients:
        fail("Pass Google or Microsoft credentials to check. See `agent-perms check --help`.")
    color = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and not args.no_color
    ok = True
    if "google" in clients:
        ok &= print_results("Google Workspace", check_google(clients["google"], args.google_domain), color)
    if "microsoft" in clients:
        ok &= print_results("Microsoft 365 / Entra ID", check_microsoft(clients["microsoft"]), color)
    print("\nReady to scan." if ok else "\nFix the failed checks above, then run `agent-perms scan`.")
    return 0 if ok else 1


def cmd_catalog(args) -> int:
    for app in ai_catalog()["apps"]:
        print(f"{app['name']:40} {app['category']:18} {app['vendor']}")
    return 0


def _add_credentials(s: argparse.ArgumentParser) -> None:
    g = s.add_argument_group("Google Workspace")
    g.add_argument("--google-key", metavar="FILE", help="service account key JSON with domain-wide delegation")
    g.add_argument("--google-admin", metavar="EMAIL", help="admin user the service account impersonates")
    g.add_argument("--google-token", metavar="TOKEN", help="OAuth access token with the admin scopes (or AGENT_PERMS_GOOGLE_TOKEN)")
    g.add_argument("--google-domain", metavar="DOMAIN", help="limit to one domain (default: all domains)")
    m = s.add_argument_group("Microsoft 365 / Entra ID")
    m.add_argument("--ms-tenant", metavar="ID", help="tenant ID or domain, for app sign-in")
    m.add_argument("--ms-client-id", metavar="ID", help="app registration client ID")
    m.add_argument("--ms-client-secret", metavar="SECRET", help="client secret (prefer AGENT_PERMS_MS_CLIENT_SECRET)")
    m.add_argument("--ms-token", metavar="TOKEN",
                   help="Graph access token, e.g. from `az account get-access-token --resource-type ms-graph` (or AGENT_PERMS_MS_TOKEN)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-perms",
        description="Audit OAuth permissions held by AI apps and agents in Google Workspace and Microsoft 365.",
    )
    p.add_argument("--version", action="version", version=f"agent-perms {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan tenants and write a report plus revoke scripts")
    s.add_argument("--demo", action="store_true", help="use built-in sample data (no credentials needed)")
    _add_credentials(s)
    i = s.add_argument_group("Offline input")
    i.add_argument("--from-gam-csv", metavar="FILE", help="read `gam all users print tokens` CSV output instead of calling Google")
    i.add_argument("--from-raw", metavar="FILE", help="re-analyze grants saved earlier with --save-raw")
    i.add_argument("--save-raw", metavar="FILE", help="save the collected grants as JSON for later offline analysis")
    u = s.add_argument_group("Usage")
    u.add_argument("--last-used", action="store_true",
                   help="look up when each app was last used (needs one extra read permission, see docs/setup.md)")
    u.add_argument("--stale-days", type=int, default=90, metavar="N", help="flag apps unused for N days (default: %(default)s)")
    u.add_argument("--lookback-days", type=int, default=180, metavar="N",
                   help="how far back to look for Google token activity (default: %(default)s, the log's retention)")
    u.add_argument("--workers", type=int, default=8, metavar="N", help="parallel API requests (default: %(default)s)")
    o = s.add_argument_group("Output")
    o.add_argument("-o", "--output", default="agent-perms-report", metavar="DIR", help="output folder (default: %(default)s)")
    o.add_argument("--all-apps", action="store_true", help="include every third-party app, not only AI apps")
    o.add_argument("--catalog", metavar="FILE", help="extra AI app catalog JSON to merge")
    o.add_argument("--revoke-min", choices=SEVERITIES, default="medium", help="generate revoke commands at this severity and above")
    o.add_argument("--baseline", metavar="REPORT_JSON",
                   help="compare with an earlier report.json and mark what is new; apps no longer reported are listed as removed")
    o.add_argument("--only-new", action="store_true", help="with --baseline, report only new or changed apps")
    o.add_argument("--sarif", action="store_true", help="print a SARIF 2.1.0 report to stdout (report.sarif is also written)")
    o.add_argument("--fail-on", choices=SEVERITIES, help="exit with code 2 if any finding is at this severity or above (for CI)")
    o.add_argument("--json", action="store_true", help="print the JSON report to stdout")
    o.add_argument("--no-files", action="store_true", help="do not write report files")
    o.add_argument("--no-color", action="store_true", help="disable colors")
    s.set_defaults(func=cmd_scan)

    k = sub.add_parser("check", help="test your credentials and show which permissions are missing")
    _add_credentials(k)
    k.add_argument("--no-color", action="store_true", help="disable colors")
    k.set_defaults(func=cmd_check)

    c = sub.add_parser("catalog", help="list the AI apps agent-perms recognizes")
    c.set_defaults(func=cmd_catalog)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
