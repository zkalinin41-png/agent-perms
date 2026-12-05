# Changelog

## [0.4.0] - 2026-12-05

- A malformed or non-JSON Google service account key exits 1 and names the file, instead of raising a traceback.
- HTTP 401 and 403 are different errors. 401 means the token was rejected. 403 means a permission or admin role
  is missing. A rate limit is described as a rate limit.
- A GAM CSV with no token rows exits 1 and names the file.
- `report.sarif` is a SARIF 2.1.0 copy of the findings. `--sarif` prints it to stdout. Results have no source
  locations, because these are tenant grants.
- `--baseline` records apps that are no longer reported (`removed` in `report.json`, plus the Markdown and HTML
  reports). That is not a claim that the grant was revoked.
- Missing files, bad encodings, non-JSON API bodies, repeated page tokens, and network errors exit 1 with a message.

## [0.3.0] - 2026-12-03

- `agent-perms check`: tests credentials against every API the scan uses and prints the exact permission or
  admin role to add for each failure. Optional checks (for `--last-used`) show as SKIP, not FAIL.
- `--baseline report.json` marks apps, scopes and users that are new since an earlier scan;
  `--only-new` limits the report (and `--fail-on`) to those changes, for weekly alerts.

## [0.2.0] - 2026-12-03

- `--last-used`: looks up when each app was last used (Google OAuth token audit log, Entra service principal
  sign-in activity) and flags apps unused for `--stale-days` (default 90) as safe to revoke.
- `--from-gam-csv`: analyze `gam all users print tokens` output with no API setup.
- `--save-raw` / `--from-raw`: save collected grants and re-analyze them offline.
- New self-contained `report.html`.
- Large tenants: parallel requests (`--workers`), automatic retries with backoff on 429, 5xx and Google
  rate-limit errors, clearer network and permission errors.
- AI app catalog grew from 39 to 85 entries; false-positive tests against common SaaS apps.
- Requires Python 3.10+.

## [0.1.0] - 2026-12-03

First release.

- `agent-perms scan` reads third-party OAuth grants from Google Workspace (Directory API tokens) and
  Microsoft 365 / Entra ID (delegated permission grants and application permissions).
- Recognizes 39 AI apps and agent platforms by name, plus a keyword fallback for unknown AI apps.
- Risk tiers for about 100 Google and Microsoft scopes, with narrower alternatives where they exist.
- Writes `report.md`, `report.json`, `revoke-google.sh` (GAM) and `revoke-m365.ps1` (Microsoft Graph PowerShell).
- `--demo` mode with sample data, `--fail-on` for CI and cron alerts, `--all-apps`, custom catalogs.
- Read-only: the tool never changes your tenant.
