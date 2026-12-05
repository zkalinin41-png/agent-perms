# agent-perms

[![CI](https://github.com/zkalinin41-png/agent-perms/actions/workflows/ci.yml/badge.svg)](https://github.com/zkalinin41-png/agent-perms/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zkalinin41-png/agent-perms)](https://github.com/zkalinin41-png/agent-perms/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)

**Your users connected ChatGPT to their Gmail. Someone gave an n8n workflow access to every mailbox. A "Copilot"
agent can edit every SharePoint site. Do you know which ones?**

`agent-perms` finds every AI app and agent with OAuth access to your Google Workspace or Microsoft 365 tenant,
shows exactly what each one can read, change or send, flags what's excessive or unused, and writes the revoke
commands for you. Free, open source, and read-only: it never changes anything in your tenant.

```bash
pipx install "agent-perms[google] @ git+https://github.com/zkalinin41-png/agent-perms.git"
agent-perms scan --demo      # see a full report in 10 seconds, no credentials needed
```

![agent-perms scan --demo](docs/demo.svg)

### What it finds

- **AI apps with full control** of mail, Drive, OneDrive or SharePoint, when read access to a few files would do
- **Tenant-wide consents** where one admin click gave an AI app access to every user's data
- **Agents that act with no user signed in** (application permissions), the riskiest kind
- **Grants nobody uses anymore**, which are safe to revoke today
- **New AI apps since last week**, so a scheduled run alerts you only when something changes

It recognizes ChatGPT, Claude, Copilot agents, Perplexity, n8n, Zapier, Make, meeting note-takers (Otter,
Fireflies, Read AI...), coding agents and 80+ more, and it flags unknown apps that look like AI for review.
See a full [sample report](docs/sample-report.md).

If this saves you an afternoon in the admin console, starring the repository helps other admins find it.

## Why

AI assistants and agent platforms ask for broad OAuth scopes ("read and write all files", "full Gmail access")
because it is easier than asking for narrow ones. One click by one user, or one admin consent, and an agent can
read every mailbox or edit every SharePoint site. Enterprise SaaS-security products catch this, but they are
priced for enterprises. Small teams usually have nothing but the admin console, one app at a time.

## Install

Python 3.10 or newer. Install straight from GitHub with [pipx](https://pipx.pypa.io):

```bash
pipx install "agent-perms[google] @ git+https://github.com/zkalinin41-png/agent-perms.git"
agent-perms scan --demo        # try it with sample data, no credentials needed
```

Or download the wheel from the [latest release](https://github.com/zkalinin41-png/agent-perms/releases/latest).
The current tagged release is v0.3.0: `pipx install "./agent_perms-0.3.0-py3-none-any.whl[google]"`.
Installing from git, as above, tracks the default branch, which can be ahead of that tag.
The `[google]` extra adds `google-auth`, which is only needed for Google Workspace scans with a service account key.

## Scan your tenant

Run `agent-perms check` with the same options first. It tests each API the scan uses and tells you exactly
which permission or admin role is missing:

```console
$ agent-perms check --ms-token "$AGENT_PERMS_MS_TOKEN"

Microsoft 365 / Entra ID
  PASS  List enterprise apps
  PASS  List delegated permission grants
  PASS  List users
  SKIP  Read app sign-in activity (--last-used)  (HTTP 403 Insufficient privileges)
        Fix: Optional, for --last-used: grant AuditLog.Read.All ...

Ready to scan.
```

### Microsoft 365 / Entra ID (quickest path: Azure CLI)

Sign in as a user with the **Global Reader** role, then:

```bash
az login --allow-no-subscriptions
export AGENT_PERMS_MS_TOKEN=$(az account get-access-token --resource-type ms-graph --query accessToken -o tsv)
agent-perms scan
```

For scheduled runs, use an app registration with the `Directory.Read.All` application permission:

```bash
export AGENT_PERMS_MS_CLIENT_SECRET=...
agent-perms scan --ms-tenant contoso.onmicrosoft.com --ms-client-id <app-id>
```

### Google Workspace

Use a service account with domain-wide delegation for two read scopes, impersonating an admin:

```bash
agent-perms scan --google-key sa-key.json --google-admin admin@yourdomain.com
```

Step-by-step setup for both platforms, including the exact admin roles: [docs/setup.md](docs/setup.md).

### Already use GAM?

Skip the API setup entirely:

```bash
gam all users print tokens > tokens.csv
agent-perms scan --from-gam-csv tokens.csv
```

### Both at once

Pass both sets of options in one run; findings are merged into one report.

## What you get

| File | What it is |
|---|---|
| `report.html` | Self-contained HTML report (no external assets) to open in a browser or email to your team |
| `report.md` | Human-readable report: summary table, every app with its risky scopes, a narrower scope to ask the vendor for, and the revoke commands |
| `report.json` | Same data for pipelines and SIEMs. With `--baseline`, `removed` lists apps from the earlier report that this scan no longer reports |
| `report.sarif` | SARIF 2.1.0 of the same findings, for CI. These are tenant grants, so results have no source-file locations |
| `revoke-google.sh` | [GAM](https://github.com/GAM-team/GAM) commands that revoke each risky token (`gam user <email> delete token clientid <id>`) |
| `revoke-m365.ps1` | Microsoft Graph PowerShell commands that remove each risky grant, with a commented "keep only the low-risk scopes" alternative |

Useful options:

```
--last-used         look up when each app was last used and flag ones unused for 90+ days
--stale-days 60     change the "unused" threshold
--from-gam-csv F    analyze `gam all users print tokens` output, no API setup needed
--save-raw F        save collected grants; --from-raw F re-analyzes them offline later
--workers 16        more parallel API requests for large tenants (retries on throttling are automatic)
--baseline OLD.json compare with last week's report.json and mark new apps, scopes and users. Apps no longer reported are listed under removed
--only-new          with --baseline, report only what changed
--sarif             print a SARIF 2.1.0 report to stdout. report.sarif is written either way
--all-apps          include every third-party app, not only AI apps
--revoke-min high   only generate revoke commands for high and critical findings
--fail-on high      exit with code 2 if anything is high or worse (for CI or cron alerts)
--json              print the JSON report to stdout
--catalog my.json   add your own AI apps or verified client IDs
```

## How it decides what is excessive

Every scope is placed in a risk tier ([scopes.json](agent_perms/data/scopes.json)):

| Tier | Examples |
|---|---|
| critical | `https://mail.google.com/`, `drive`, `Mail.ReadWrite`, `Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Directory.ReadWrite.All` |
| high | `gmail.readonly`, `gmail.send`, `drive.readonly`, `Mail.Read`, `Mail.Send`, `Files.Read.All`, `Chat.Read` |
| medium | calendars, contacts, mail metadata, the user's own files |
| low | sign-in, `drive.file`, `Files.Read.Selected`, `Sites.Selected` |

An app's severity starts from its riskiest scope (critical scope = high finding, high scope = medium, and so on)
and goes up one level when the grant covers the whole tenant: admin consent for all users, or application
permissions that work with no signed-in user. Write access, unverified publishers, refresh tokens and the
number of users are listed as reasons. The rules are in [rules.py](agent_perms/rules.py), about 100 lines.

AI apps are recognized by name and publisher against a [catalog](agent_perms/data/ai_apps.json), plus a
keyword fallback ("AI", "GPT", "agent", "assistant"...) that flags unknown apps for review.

## What it does not see

- **Microsoft 365 Copilot and Gemini for Workspace.** They are first-party, so they never show up as OAuth grants.
  They act with the signed-in user's own permissions. Control them through licensing and admin policies.
  Copilot Studio agents and third-party "Copilot" apps registered in Entra *are* covered.
- **API keys and service accounts** created outside OAuth consent, and personal accounts used on company data.
- **Per-user last use.** `--last-used` reports when an app was last used across the organization
  (Google token audit log, Entra service principal sign-in activity), not per user.

## Permissions it needs

| Platform | Read (scan) | Write (only if you run the revoke scripts) |
|---|---|---|
| Google | `admin.directory.user.readonly`, `admin.directory.user.security` via domain-wide delegation. `--last-used` adds `admin.reports.audit.readonly` | Same, run through GAM by an admin with user security management rights |
| Microsoft | `Directory.Read.All`, or Global Reader via Azure CLI. `--last-used` adds `AuditLog.Read.All` | `DelegatedPermissionGrant.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All` (Cloud Application Administrator) |

## Alternatives

| Tool | Free | Google | M365 | AI-focused | Revoke commands |
|---|---|---|---|---|---|
| **agent-perms** | yes, MIT | yes | yes | yes | yes |
| Google Admin console / Entra admin center | yes | one app at a time | one app at a time | no | manual |
| [Consentra](https://github.com/waljue/Consentra) | yes | no | yes | no | no |
| [AISTY Signal](https://github.com/AistyAI/AISTY-Signal) | yes | yes | yes | yes (sign-ups, not scopes) | no |
| Nudge, Push, Torii, Zluri, Synk, Defender for Cloud Apps | paid | yes | yes | partly | in-product |

## Run it on a schedule

Use `--fail-on high` so a cron job or CI pipeline alerts when a new risky AI grant appears.
See [docs/scheduling.md](docs/scheduling.md) for a GitHub Actions example.

## Roadmap

- Per-user last-use dates
- Slack, GitHub and Salesforce connected apps
- More verified client IDs in the catalog (PRs very welcome)

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan finished. With `--fail-on`, nothing was at that severity or above. |
| 1 | The scan did not finish. The message names the file or the HTTP status. This includes a service account key that is not valid JSON, an empty GAM CSV, a missing input file, and HTTP 401 or 403 from the API. |
| 2 | `--fail-on` found something at that severity or above. Argparse also uses 2 when the command line itself is invalid. |

## Contributing

The easiest contribution is a catalog entry: an AI app's name pattern or a client ID you have verified in your
tenant, added to [ai_apps.json](agent_perms/data/ai_apps.json). Scope risk corrections go in
[scopes.json](agent_perms/data/scopes.json). Run `pip install -e ".[dev]" && pytest` before opening a PR.

## License

MIT
