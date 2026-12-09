# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-09 · **Branch:** `216-git-history-secrets` · **Issue:** #216

## Status

Implemented locally. The PostgreSQL suite passed with 4,997 tests and 91.22% coverage. All 49
real sandbox tests passed under runc, and all 16 Chromium repository layout tests passed.
Ruff, Pyright, import-linter, pre-commit and the production analyzer lock check passed.

## Last task

- A verified fetch releases its exact Git pack to the four code analyzers in one workflow.
- Gitleaks scans the tip tree and fetched history, groups identical credentials, and records
  historical commit SHAs. A later clean shallow scan leaves previously exposed keys open.
- The scan page shows the requested fetch depth and coverage gaps. Updated ADR 0039 and the
  multi-platform analyzer digests. A clean gitleaks build reproduced its locked digest.

## Next step

Review the #216 draft PR and its CI checks. The main-branch CI workflow publishes the locked
images to GHCR after its checks pass.

## Notes for the next agent

- Use `SCALE_BUDGET_SECONDS=180` for the full suite on a 2-core dev machine. Set
  `TEST_DATABASE_URL` to a disposable PostgreSQL `*_test` database outside `make test`.
- Authenticated GitHub App fetches can use installation proof. The production fetch task still
  needs the existing authorization-provider wiring before it can use that path.
