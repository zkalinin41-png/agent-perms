"""Command-line entry point."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

import requests

from . import __version__
from .catalog import ai_catalog, load_extra_catalog
from .models import SEVERITIES, Grant, severity_rank
from .report import console, now_iso, to_dict, write_all
from .revoke import build_plan
from .rules import audit

HELP_403 = {
    "google": ("Google returned 403. The service account needs domain-wide delegation for "
               "admin.directory.user.readonly and admin.directory.user.security, and --google-admin "
               "must be an admin who can manage user security."),
    "microsoft": ("Microsoft Graph returned 403. The app or token needs Directory.Read.All "
                  "(or Application.Read.All + DelegatedPermissionGrant.Read.All + User.ReadBasic.All)."),
}


def _log(msg: str) -> None:
    print(f"  {msg}", file=sys.stderr)


def _collect(args) -> (List[Grant], List[str]):
    if args.demo:
        from . import demo
        return demo.grants(), ["google (demo)", "microsoft (demo)"]

    grants: List[Grant] = []
    platforms: List[str] = []

    g_token = args.google_token or os.environ.get("AGENT_PERMS_GOOGLE_TOKEN")
    if args.google_key or g_token:
        from .providers import google
        if g_token:
            client = google.GoogleClient.from_token(g_token)
        else:
            if not args.google_admin:
                sys.exit("--google-key needs --google-admin (an admin email to impersonate)")
            client = google.GoogleClient.from_service_account(args.google_key, args.google_admin)
        _log("google: listing users and their OAuth tokens")
        grants += _guard("google", lambda: google.collect(client, args.google_domain, _log))
        platforms.append("google")

    m_token = args.ms_token or os.environ.get("AGENT_PERMS_MS_TOKEN")
    m_secret = args.ms_client_secret or os.environ.get("AGENT_PERMS_MS_CLIENT_SECRET")
    if args.ms_tenant or m_token:
        from .providers import microsoft
        if m_token:
            client = microsoft.GraphClient.from_token(m_token)
        else:
            if not (args.ms_client_id and m_secret):
                sys.exit("--ms-tenant needs --ms-client-id and a secret (--ms-client-secret or AGENT_PERMS_MS_CLIENT_SECRET)")
            client = microsoft.GraphClient.from_client_secret(args.ms_tenant, args.ms_client_id, m_secret)
        _log("microsoft: listing enterprise apps and permission grants")
        grants += _guard("microsoft", lambda: microsoft.collect(client, _log))
        platforms.append("microsoft")

    if not platforms:
        sys.exit("Nothing to scan. Pass Google or Microsoft credentials, or try --demo. See `agent-perms scan --help`.")
    return grants, platforms


def _guard(platform: str, fn):
    try:
        return fn()
    except requests.HTTPError as e:
        code = e.response.status_code if e.response is not None else "?"
        if code in (401, 403):
            sys.exit(f"{HELP_403[platform]}\n({code}: {e.response.text[:300]})")
        sys.exit(f"{platform}: API error {code}: {e}")


def cmd_scan(args) -> int:
    if args.catalog:
        load_extra_catalog(args.catalog)
    grants, platforms = _collect(args)
    findings = audit(grants, include_all=args.all_apps)
    meta = {"generated_at": now_iso(), "platforms": platforms}

    if args.json:
        json.dump(to_dict(findings, meta), sys.stdout, indent=2)
        print()
    else:
        console(findings, color=False if args.no_color else None)

    if not args.no_files:
        plan = build_plan(findings, args.revoke_min)
        paths = write_all(findings, meta, args.output, plan, args.revoke_min)
        if not args.json:
            print("Wrote " + ", ".join(paths), file=sys.stderr)
            if plan:
                print(f"{len(plan)} revoke commands generated for {args.revoke_min}+ findings. "
                      "Nothing was changed; review the scripts before running them.", file=sys.stderr)

    if args.fail_on and any(severity_rank(f.severity) >= severity_rank(args.fail_on) for f in findings):
        return 2
    return 0


def cmd_catalog(args) -> int:
    for app in ai_catalog()["apps"]:
        print(f"{app['name']:40} {app['category']:18} {app['vendor']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-perms",
        description="Audit OAuth permissions held by AI apps and agents in Google Workspace and Microsoft 365.",
    )
    p.add_argument("--version", action="version", version=f"agent-perms {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan tenants and write a report plus revoke scripts")
    s.add_argument("--demo", action="store_true", help="use built-in sample data (no credentials needed)")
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
    o = s.add_argument_group("Output")
    o.add_argument("-o", "--output", default="agent-perms-report", metavar="DIR", help="output folder (default: %(default)s)")
    o.add_argument("--all-apps", action="store_true", help="include every third-party app, not only AI apps")
    o.add_argument("--catalog", metavar="FILE", help="extra AI app catalog JSON to merge")
    o.add_argument("--revoke-min", choices=SEVERITIES, default="medium", help="generate revoke commands at this severity and above")
    o.add_argument("--fail-on", choices=SEVERITIES, help="exit with code 2 if any finding is at this severity or above (for CI)")
    o.add_argument("--json", action="store_true", help="print the JSON report to stdout")
    o.add_argument("--no-files", action="store_true", help="do not write report files")
    o.add_argument("--no-color", action="store_true", help="disable colors")
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("catalog", help="list the AI apps agent-perms recognizes")
    c.set_defaults(func=cmd_catalog)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
