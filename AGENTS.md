# agent-perms

Read-only audit of AI-app OAuth grants in Google Workspace and Microsoft 365. Flags excessive scopes and writes revoke scripts. Never changes a tenant.

Version: `agent_perms/__init__.py` must match `pyproject.toml`. Python 3.10+.

## After compaction

Read this file and the head of `docs/agent-memory/WORKLOG.md` only. Open other files when the task needs them. Do not auto-load `docs/agent-memory/archive/` or `DECISIONS.md`.

Update memory at milestones only, with a brief diff. Not every turn. Never put logs or code in memory files.

## Architecture

| Path | Role |
|---|---|
| `agent_perms/cli.py` | `scan`, `check`, `catalog`. Exit codes below. |
| `agent_perms/errors.py` | `fail()`: stderr line, exit 1. |
| `agent_perms/providers/google.py` | Directory users and tokens. Key file or bearer token. |
| `agent_perms/providers/microsoft.py` | Graph delegated grants and app-only roles. |
| `agent_perms/http.py` | GET retry on 429, 5xx, Google rate-limit 403. |
| `agent_perms/importers.py` | GAM CSV and raw grant JSON. |
| `agent_perms/catalog.py` | `data/ai_apps.json`, `data/scopes.json`. |
| `agent_perms/rules.py` | Grants to findings. |
| `agent_perms/report.py` | Console, Markdown, JSON, file writer. |
| `agent_perms/sarif.py` | SARIF 2.1.0. No source locations. |
| `agent_perms/html_report.py` | Self-contained HTML. |
| `agent_perms/baseline.py` | Diff vs earlier `report.json`, including apps no longer reported. |
| `agent_perms/revoke.py` | GAM and Graph PowerShell scripts. Not executed. |
| `agent_perms/check.py` | Probe each API; name the missing permission. |
| `agent_perms/demo.py` | Sample data for `--demo`. |
| `docs/setup.md` | Admin roles and scopes. |
| `docs/scheduling.md` | Cron and GitHub Actions. |

## Conventions

- Read-only. Revoke output is a script an admin reviews.
- Dependencies: `requests`, optional `google-auth` (`[google]`). No paid APIs.
- No unverified catalog client IDs. No invented scope facts.
- Exit 1: bad input, credentials, network, or API error. Name the file or the real HTTP status. Exit 2: `--fail-on`, or argparse. Exit 0: finished.
- 401: token rejected. 403: permission or admin role. Rate limit: rate limit.
- Empty GAM CSV (no token rows) exits 1.
- Baseline "removed" means no longer reported, not revoked.
- Console output changes: regenerate `docs/demo.svg` via `scripts/render_demo.py`.
- No linter or typechecker. Do not claim ruff or mypy ran.

## Commands

Setup: `pip install -e ".[dev,google]"` (dev extra is pytest). Test: `pytest -q`. Lint: none. Typecheck: none. Demo: `agent-perms scan --demo --no-files`.

CI (`.github/workflows/ci.yml`): pytest and that demo on Python 3.10, 3.12, 3.13.

Release: matching version in `__init__.py` and `pyproject.toml`, a `CHANGELOG.md` section for that version, tag `vx.y.z`. `.github/workflows/release.yml` checks the tag equals the package version and publishes the wheel.

## Memory caps

- This file: about 100 lines or less.
- `docs/agent-memory/WORKLOG.md`: last 3 to 5 milestones, about 60 lines or less. Move older entries to `docs/agent-memory/archive/`.
- `docs/agent-memory/DECISIONS.md`: short ADRs. Open only when a past choice matters.
