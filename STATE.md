# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-25 · **Branch:** `111-ai-risk-chains` · **Issue:** #111 (AI risk chains across DNS, website, code and binary findings)

## Status

PR #271 (`111-ai-risk-chains`) addresses both round-1 and round-2 Codex P2 review findings on #111
and is being re-reviewed by Codex before squash-merge.

## Last task

Addressed Codex round-2 P2 review findings on PR #271 (`111-ai-risk-chains`):
- `src/attacksurf/services/risk_chains.py`: serialized `queue_org_risk_chains` check-and-create
  under an `Org` row lock with strict `Org` -> `Job` lock order in `_finish_job_and_read_refresh`
  (called before FK-bearing writes in `run_org_risk_chains`).
- `src/attacksurf/services/risk_chains.py` + `src/attacksurf/services/summary.py`: honored
  `model` in the enqueue cache check (deferring to the worker when omitted) and passed
  `model=config.model` from all three scan-summary triggers; added `_effective_model` for
  follow-up runs.
- Added model-change and real two-thread Postgres serialization tests in
  `tests/integration/services/test_risk_chains.py`; updated ADR 0048.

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
