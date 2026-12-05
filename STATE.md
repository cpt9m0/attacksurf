# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `90-github-app` · **Issue:** #90 (PR #234)

## Status
Merge conflicts with `origin/main` (`03e7f7f`) are resolved on `90-github-app`, Alembic stays at
single head `0019`, and all local checks (`ruff`, `pyright`, `lint-imports`, full `pytest` +
coverage) pass. Ready for CI verification and review/merge on PR #234.

## Last task
- Merged `origin/main` (`03e7f7f`) into `90-github-app` and resolved the 3 merge conflicts in
  `src/attacksurf/web/api/v1.py`, `tests/integration/web/test_route_security.py`, and
  `tests/unit/test_config.py`.
- Updated `CHANGELOG.md` (`[Unreleased]`) with the `#90` GitHub App entry and verified Alembic has
  a single head (`0019`).
- Verified `uv run ruff format --check .`, `uv run ruff check .`, `uv run lint-imports`,
  `uv run pyright`, and full `pytest` against PostgreSQL.

## Next step
1. Monitor CI on PR #234 (`90-github-app`).
2. Address any review feedback and merge PR #234 to `main`.

## Open threads
- Pack-aware analysis remains #216; fetched Git packs cannot be rescanned by the archive analyzer.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on a 2-core dev machine. For DB tests outside
  `make test`, point `TEST_DATABASE_URL` at a `*_test` database (`docs/development.md`).
- Chromium runs with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`.
