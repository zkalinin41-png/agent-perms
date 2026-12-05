# Work log

Newest first. At each milestone, and before ending a turn, add a dated entry: what changed, why, what is next, open issues.

## 2026-12-05 — Project memory

**What.** Added `AGENTS.md`, this log, and `docs/agent-memory/DECISIONS.md`.

**Why.** Keep architecture and the v0.4.0 choices available after session compaction.

**Next.** Same as the polish entry below.

**Open.** Same as below.

## 2026-12-05 — CLI polish (v0.4.0)

Shipped on `main` as `4da36bce3983c5b1a093c140e7e5f2da9570b2b2` (squash of PR #1).

**What.** Bad or non-JSON Google service-account keys, empty GAM CSVs, missing files, bad encodings, non-JSON API bodies, repeated page tokens, and network errors exit 1 with a message instead of a traceback or a silent 0. HTTP 401 and 403 have separate text. Rate limits are not described as missing permissions. `report.sarif` and `--sarif` added. `--baseline` lists apps no longer reported. README star emoji removed. Tests: 98 passed locally; CI on Python 3.10, 3.12, and 3.13 green ([run 47565966750](https://github.com/zkalinin41-png/agent-perms/actions/runs/47565966750)).

**Why.** An external stress test found install, demo, tests, and CI already green, and these failure modes uncaught or mislabeled.

**Next.** Tag `v0.4.0` only when a release is wanted (`__version__` already says 0.4.0; the newest GitHub release tag is still v0.3.0). Optional later: per-user last use, Slack/GitHub/Salesforce, verified catalog IDs.

**Open.** GitHub topic update (`oauth`, `security`, `microsoft-365`, `google-workspace`, `ai-security`, `audit`, `shadow-ai`) returned HTTP 403 for this token. No linter or typechecker. Catalog client IDs are still empty on purpose.

## 2026-12-03 — v0.3.0 and v0.2.0

`check` probes each API and names the missing permission. `--baseline` / `--only-new` mark new apps, scopes, and users. v0.2.0 added `--last-used`, GAM CSV, raw grant files, HTML, retries, and a larger catalog (85 name patterns, no verified client IDs).
