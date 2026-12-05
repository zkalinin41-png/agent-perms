# Decisions

Short ADRs. Open this file only when a past choice matters. Accepted unless marked otherwise.

## ADR-001 — Read-only scanner

Lists grants and writes revoke scripts. Does not call delete or consent APIs.

## ADR-002 — Severity starts from the riskiest scope

Critical scope starts at high, high at medium, medium at low, otherwise info. Tenant-wide consent or app-only permissions raise one level. Other facts are reasons, not extra bumps. See `rules.py` and `data/scopes.json`.

## ADR-003 — Minimal dependencies

`requests`, plus optional `google-auth`. No paid APIs.

## ADR-004 — Exit codes

0 finished. 1 did not finish (input, credentials, network, API), via `errors.fail`. 2 is `--fail-on` or argparse.

## ADR-005 — 401, 403, and rate limits stay distinct

401: token rejected. 403: permission or admin role. 429 and Google rate-limit 403: rate limit, after retries in `http.py`.

## ADR-006 — Empty GAM CSV is an error

No token rows exits 1 and names the file. Rows that parse are a successful scan even with no AI apps.

## ADR-007 — SARIF has no source locations

Findings are tenant grants. `report.sarif` is SARIF 2.1.0 with no artifact URIs. `--sarif` prints it.

## ADR-008 — Baseline "removed" is not "revoked"

Absent versus the previous report means no longer reported. Do not call that a revoke.

## ADR-009 — No unverified catalog data

Name and publisher patterns only. Client ids stay empty until verified in a tenant.

## ADR-010 — No lint or typecheck gate yet

CI is pytest and `agent-perms scan --demo --no-files` on 3.10, 3.12, and 3.13.
