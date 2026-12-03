# Changelog

## [0.1.0] - 2026-12-03

First release.

- `agent-perms scan` reads third-party OAuth grants from Google Workspace (Directory API tokens) and
  Microsoft 365 / Entra ID (delegated permission grants and application permissions).
- Recognizes 39 AI apps and agent platforms by name, plus a keyword fallback for unknown AI apps.
- Risk tiers for about 100 Google and Microsoft scopes, with narrower alternatives where they exist.
- Writes `report.md`, `report.json`, `revoke-google.sh` (GAM) and `revoke-m365.ps1` (Microsoft Graph PowerShell).
- `--demo` mode with sample data, `--fail-on` for CI and cron alerts, `--all-apps`, custom catalogs.
- Read-only: the tool never changes your tenant.
