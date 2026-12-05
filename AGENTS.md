# agent-perms

Read-only audit of OAuth grants that AI apps and agents hold in Google Workspace and Microsoft 365. It flags excessive scopes and writes revoke scripts. It never changes a tenant.

Version lives in `agent_perms/__init__.py` and must match `pyproject.toml`. Python 3.10+.

## Architecture

| Path | Role |
|---|---|
| `agent_perms/cli.py` | Commands: `scan`, `check`, `catalog`. Exit codes below. |
| `agent_perms/errors.py` | `fail()`: one stderr line, exit 1. No traceback. |
| `agent_perms/providers/google.py` | Directory API users and tokens. Service-account key or bearer token. |
| `agent_perms/providers/microsoft.py` | Graph delegated grants and app-only role assignments. |
| `agent_perms/http.py` | GET with backoff on 429, 5xx, and Google rate-limit 403s. |
| `agent_perms/importers.py` | GAM CSV and raw grant JSON. |
| `agent_perms/catalog.py` | `data/ai_apps.json`, `data/scopes.json`. |
| `agent_perms/rules.py` | Grants to findings. Severity rules are about 100 lines. |
| `agent_perms/report.py` | Console, Markdown, JSON, and the file writer. |
| `agent_perms/sarif.py` | SARIF 2.1.0. No source locations. |
| `agent_perms/html_report.py` | Self-contained HTML. |
| `agent_perms/baseline.py` | Diff against an earlier `report.json`, including apps no longer reported. |
| `agent_perms/revoke.py` | GAM and Microsoft Graph PowerShell scripts. Not executed. |
| `agent_perms/check.py` | Probe each API and print the missing permission. |
| `agent_perms/demo.py` | Sample data for `--demo`. |
| `docs/setup.md` | Admin roles and scopes. |
| `docs/scheduling.md` | Cron and GitHub Actions. |

## Conventions

- The scanner stays read-only. Revoke output is a script an admin reviews.
- Dependencies stay at `requests`, plus optional `google-auth` (`[google]`).
- Do not add catalog client IDs you have not verified in a tenant. Do not invent scope facts.
- A bad input or API failure exits 1 with a message that names the file or the real HTTP status. `--fail-on` exits 2. Argparse also uses 2.
- HTTP 401 means the token was rejected. HTTP 403 means a permission or admin role is missing. A rate limit is a rate limit.
- An empty GAM CSV (no token rows) exits 1.
- `--baseline` "removed" means no longer reported, not revoked.
- Console output changes: regenerate `docs/demo.svg` with `python scripts/render_demo.py`.
- There is no linter or typechecker config. Do not claim `ruff` or `mypy` ran unless you add them.

## Commands

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,google]"   # setup; dev extra is pytest
pytest -q                        # test
agent-perms scan --demo --no-files   # demo, no credentials
```

Lint and typecheck: none configured. CI (`.github/workflows/ci.yml`) is `pytest -q` and `agent-perms scan --demo --no-files` on Python 3.10, 3.12, and 3.13.

Release: set `__version__` and `pyproject.toml` to the same value, add a `CHANGELOG.md` section `## [x.y.z]`, then push tag `vx.y.z`. `.github/workflows/release.yml` builds the wheel and publishes that changelog section. The tag must equal the package version.

## Memory

Update these at each milestone and before ending a turn:

- `docs/agent-memory/WORKLOG.md` — what changed, why, what is next, open issues.
- `docs/agent-memory/DECISIONS.md` — short ADR when a choice should stick.

Keep each file under about 150 lines. Link new modules from the table above.
