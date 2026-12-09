# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-09 · **Branch:** `91-github-push-rescans` · **Issue:** #91

## Status

GitHub App push rescans are implemented locally. The PostgreSQL suite passed with 5,011 tests
and 91.17% coverage (155 skipped). Ruff, Pyright, import-linter, pre-commit and the Alembic
upgrade/downgrade round trip passed.

## Last task

- Signed GitHub deliveries are deduplicated and default-branch pushes coalesce for 60 seconds.
- The minute dispatcher recovers interrupted publication with the committed fetch job ID.
- The fetch worker mints repository-scoped installation tokens and records the fetched SHA.
- Installation access removal cancels pending work and prevents fetched packs from entering analysis.

## Next step

Review the #91 draft PR and check CI before marking it ready.

## Notes for the next agent

- Deploy migration `0022` with the web and worker changes. Enable GitHub App Push events and run
  Beat and the passive, fetch and sandbox analysis workers.
- Use `SCALE_BUDGET_SECONDS=180` and a disposable PostgreSQL `*_test` database for the full suite.
