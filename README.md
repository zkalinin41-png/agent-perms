# agent-perms

**Find out what your AI apps and agents can actually touch in Google Workspace and Microsoft 365.**

`agent-perms` is a free, open-source, read-only CLI. It lists every AI app and agent platform your users
(or your admins) connected through OAuth (ChatGPT, Claude, Copilot-branded agents, n8n, Zapier, meeting
note-takers and 30+ more), shows the scopes each one holds, flags the excessive ones, and writes
ready-to-review revoke scripts.

It never changes anything in your tenant. You read the report, then decide what to run.

```console
$ agent-perms scan --demo

Found 11 AI apps and agents with OAuth access (2 critical, 3 high, 4 medium, 2 low)

 CRITICAL  Sales Copilot Agent  [M365, assistant, all users (admin consent)]
           - Full control of a data store: Sites.ReadWrite.All, Files.ReadWrite.All
           - Can change or delete data (Sites.ReadWrite.All, Files.ReadWrite.All); most AI assistants only need read access
           - Admin consent covers every user in the tenant
           - Holds refresh tokens (offline_access), so access persists after sign-out
 CRITICAL  n8n  [M365, automation, app-only (all users)]
           - Full control of a data store: Mail.ReadWrite
           - Application permissions: acts with no signed-in user, across all users
           - Publisher is not verified
 HIGH      Zapier  [Google, automation, 1 user]
           - Full control of a data store: mail.google.com/
 MEDIUM    ChatGPT  [Google, assistant, 5 users]
           - Broad read or send-as access: drive.readonly
 ...

Wrote agent-perms-report/report.md, report.json, revoke-google.sh, revoke-m365.ps1
16 revoke commands generated for medium+ findings. Nothing was changed; review the scripts before running them.
```

## Why

AI assistants and agent platforms ask for broad OAuth scopes ("read and write all files", "full Gmail access")
because it is easier than asking for narrow ones. One click by one user, or one admin consent, and an agent can
read every mailbox or edit every SharePoint site. Enterprise SaaS-security products catch this, but they are
priced for enterprises. Small teams usually have nothing but the admin console, one app at a time.

## Install

```bash
pipx install "agent-perms[google]"      # or: pip install "agent-perms[google]"
agent-perms scan --demo                  # try it with sample data, no credentials needed
```

Until the first PyPI release, install from source:

```bash
pipx install "agent-perms[google] @ git+https://github.com/zkalinin41-png/agent-perms.git"
```

Python 3.9 or newer.

## Scan your tenant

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

### Both at once

Pass both sets of options in one run; findings are merged into one report.

## What you get

| File | What it is |
|---|---|
| `report.md` | Human-readable report: summary table, every app with its risky scopes, a narrower scope to ask the vendor for, and the revoke commands |
| `report.json` | Same data for pipelines and SIEMs |
| `revoke-google.sh` | [GAM](https://github.com/GAM-team/GAM) commands that revoke each risky token (`gam user <email> delete token clientid <id>`) |
| `revoke-m365.ps1` | Microsoft Graph PowerShell commands that remove each risky grant, with a commented "keep only the low-risk scopes" alternative |

Useful options:

```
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
- **Last-used time** of each grant (planned, via Google Reports API and Entra sign-in logs).

## Permissions it needs

| Platform | Read (scan) | Write (only if you run the revoke scripts) |
|---|---|---|
| Google | `admin.directory.user.readonly`, `admin.directory.user.security` via domain-wide delegation | Same, run through GAM by an admin with user security management rights |
| Microsoft | `Directory.Read.All`, or Global Reader via Azure CLI | `DelegatedPermissionGrant.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All` (Cloud Application Administrator) |

## Alternatives

| Tool | Free | Google | M365 | AI-focused | Revoke commands |
|---|---|---|---|---|---|
| **agent-perms** | yes, MIT | yes | yes | yes | yes |
| Google Admin console / Entra admin center | yes | one app at a time | one app at a time | no | manual |
| [Consentra](https://github.com/waljue/Consentra) | yes | no | yes | no | no |
| [AISTY Signal](https://github.com/AistyAI/AISTY-Signal) | yes | yes | yes | yes (sign-ups, not scopes) | no |
| Nudge, Push, Torii, Zluri, Synk, Defender for Cloud Apps | paid | yes | yes | partly | in-product |

## Roadmap

- Import from `gam print tokens` CSV so GAM users need no extra setup
- Last-used date for each grant, and "unused for 90 days" findings
- HTML report
- Slack, GitHub and Salesforce connected apps
- More verified client IDs in the catalog (PRs very welcome)

## Contributing

The easiest contribution is a catalog entry: an AI app's name pattern or a client ID you have verified in your
tenant, added to [ai_apps.json](agent_perms/data/ai_apps.json). Scope risk corrections go in
[scopes.json](agent_perms/data/scopes.json). Run `pip install -e ".[dev]" && pytest` before opening a PR.

## License

MIT
