# Decisions

Short ADR-style notes. Add one when a choice should outlive the PR. Status is accepted unless marked otherwise.

## ADR-001 — Read-only scanner

The tool lists grants and writes revoke scripts. It does not call delete or consent APIs. Admins run `revoke-google.sh` (GAM) or `revoke-m365.ps1` themselves.

## ADR-002 — Severity starts from the riskiest scope

Critical scope starts at high, high at medium, medium at low, otherwise info. Tenant-wide admin consent or app-only permissions raise that one level. Write access, unverified publishers, user count, refresh tokens, and staleness are reasons, not extra bumps. Tables: `agent_perms/data/scopes.json`. Code: `agent_perms/rules.py`.

## ADR-003 — Minimal dependencies

Runtime dependency is `requests`. Google service-account auth is the optional `[google]` extra (`google-auth`). No paid APIs.

## ADR-004 — Exit codes

| Code | Meaning |
|---|---|
| 0 | Finished. With `--fail-on`, nothing at that severity or above. |
| 1 | Did not finish: bad input, credentials, network, or API error. `errors.fail`. |
| 2 | `--fail-on` matched, or argparse rejected the command. |

## ADR-005 — 401, 403, and rate limits stay distinct

401: token missing, expired, or for the wrong resource. 403: permission or admin role missing. Google `rateLimitExceeded` / `userRateLimitExceeded` and HTTP 429: rate limit, after the retries in `http.py`. Do not reuse the 403 help text for a 401.

## ADR-006 — Empty GAM CSV is an error

A CSV with no token rows exits 1 and names the file. A CSV that parses into grants is a successful scan even when none of them are AI apps.

## ADR-007 — SARIF has no source locations

Findings are tenant grants, not files. `report.sarif` is SARIF 2.1.0 with `partialFingerprints` and properties, and no artifact URIs. `--sarif` prints the same document.

## ADR-008 — Baseline "removed" is not "revoked"

Apps present in the previous `report.json` and absent from this scan are listed as no longer reported. The grant may still exist under another filter. Do not word this as a revoke.

## ADR-009 — No unverified catalog data

`ai_apps.json` matches display names (and publisher on Microsoft). `ids` stay empty until someone has seen that client ID in a tenant. Do not invent IDs, scope descriptions, or product rows.

## ADR-010 — No lint or typecheck gate yet

CI is pytest plus `agent-perms scan --demo --no-files` on 3.10, 3.12, and 3.13. Adding ruff or mypy is a separate decision. Do not report them as run when they are not configured.
