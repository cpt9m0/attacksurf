# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-25 · **Branch:** `111-ai-risk-chains` · **Issue:** #111 (AI risk chains across DNS, website, code and binary findings)

## Status

PR #271 (`111-ai-risk-chains`) addresses all 4 Codex P2 review findings on #111: local ref-to-ID
identity in `graph_digest`, connected bounded subgraph retention (discarding disconnected
candidates), preserving refresh requests during active runs, and read-time filtering of nested
summary chains (excluded from API `summary` metadata).

## Last task

Addressed all 4 Codex P2 review comments on PR #271 (`111-ai-risk-chains`):
- `src/attacksurf/ai/risk_chains.py`: hashed local ref-to-ID mapping into `graph_digest` without
  adding UUIDs to the LLM prompt.
- `src/attacksurf/domain/risk_chains.py`: replaced disconnected lexical fallback in
  `_select_bounded_assets` with connected multi-root shortest-path selection and a single-component
  check in `_build_candidate_group`.
- `src/attacksurf/services/risk_chains.py` + `src/attacksurf/workers/tasks/ai.py`: preserved
  refresh requests received while a job is `RUNNING` (and upgraded `QUEUED` jobs on `force=True`),
  committed terminal job status atomically under a row lock (`mark_completed=False`), and queued
  follow-up runs on completion.
- `src/attacksurf/services/summary_views.py` + `src/attacksurf/web/api/v1.py`: applied read-time
  filtering to `OrgExposureSummaryView.summary` and excluded raw stored `risk_chains` from
  `GET /api/v1/exposure-summary`'s `summary` metadata.
- Added regression tests across unit and integration suites and updated ADR 0048.

## Next step

Confirm CI checks and Codex re-review pass on PR #271 (`111-ai-risk-chains`), and run the opt-in
live eval (`RUN_LLM_TESTS=1 uv run pytest tests/eval/test_risk_chains_eval.py -m llm_live --no-cov -v -s`)
before merging.

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` for `tests/unit/sandbox_proxy/test_server.py` (104-byte `AF_UNIX`
  path limit) and `SCALE_BUDGET_SECONDS=600` (max allowed) for full-suite pytest runs and
  `git push` (pre-push hook runs pytest).
