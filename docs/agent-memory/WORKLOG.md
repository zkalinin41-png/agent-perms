# Work log

Last 3 to 5 milestones. Brief diffs only. Older entries live in `docs/agent-memory/archive/` and are not auto-loaded.

## 2026-12-05 — Memory

- Added `AGENTS.md`, this file, `DECISIONS.md`.
- Caps: AGENTS.md about 100 lines; this file about 60 lines and 3 to 5 milestones; archive is not auto-loaded.
- After compaction, read AGENTS.md and the head of this file only.

## 2026-12-05 — v0.4.0

- Exit 1 for bad Google keys, empty GAM CSV, missing files, bad encodings, non-JSON bodies, page-token loops, network errors.
- Distinct messages for 401, 403, and rate limits. SARIF report and `--sarif`. Baseline lists apps no longer reported. README emoji removed.
- Shipped `4da36bc` (PR #1). 98 tests. CI green on 3.10, 3.12, 3.13.
- Next: tag v0.4.0 only if releasing (package is 0.4.0; release tag is still v0.3.0).
- Open: repo topics API returned 403. No lint or typecheck. Catalog ids empty on purpose.

## 2026-12-03 — v0.3.0 / v0.2.0

- `check`. `--baseline` / `--only-new`.
- `--last-used`, GAM CSV, raw grants, HTML, retries, larger name catalog.
