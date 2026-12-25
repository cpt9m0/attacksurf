# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-25 · **Branch:** `111-ai-risk-chains` · **Issue:** #111 (AI risk chains across DNS, website, code and binary findings)

## Status

Implementation of #111 is complete on branch `111-ai-risk-chains`: deterministic graph grouping,
`risk_chains/v1` prompt/contract/validator, `org_exposure_summaries` migration `0024`,
`services/risk_chains.py` + `ai.org_risk_chains` task, dashboard card & API v1 endpoints, eval
fixtures, unit/integration tests, ADR 0048, and docs sync.

## Last task

Implemented #111 (ADR 0048) on `111-ai-risk-chains`:
- `domain/risk_chains.py`: pure deterministic grouping over `{references, serves, resolves_to}`
  with CDN IP hub guard, leaf pruning, module balancing, and global caps.
- `ai/risk_chains.py`, `ai/schemas.py`, `ai/prompts/risk_chains/v1.md`: redacted UUID-free prompt,
  `graph_digest` caching, strict Anthropic/OpenAI schema compatibility, and candidate-group ID
  validation.
- `infra/db/models.py` + migration `0024_add_org_exposure_summaries.py`.
- `services/risk_chains.py`, `services/summary.py`, `services/summary_views.py`, `workers/tasks/ai.py`.
- Dashboard card (`_org_exposure_summary.html`, `dashboard.html`, `app.css`), `web/ui.py`, and
  `web/api/v1.py`.
- Eval fixtures (`tests/fixtures/ai/risk_chains_eval/`), unit and integration tests, ADR 0048,
  `docs/security.md`, `docs/architecture.md`, `DESIGN.md`, and `CHANGELOG.md`.

## Next step

Open PR for `111-ai-risk-chains` against `main` (closes #111), confirm CI checks pass, and run the
opt-in live eval (`RUN_LLM_TESTS=1 uv run pytest tests/eval/test_risk_chains_eval.py -m llm_live --no-cov -v -s`)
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
