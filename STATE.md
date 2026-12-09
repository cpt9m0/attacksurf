# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-09 · **Branch:** `89-repo-ownership-verification` · **Issue:** #89

## Status
PR [#246](https://github.com/cpt9m0/attacksurf/pull/246) contains repository ownership
verification and the dependency audit fix. Verification binds each pack to its job and
ignores proof results that predate a newer applied default-branch observation. Local checks
pass with 4,983 tests and 91.32% coverage.

## Last task
- Persisted the time Git advertised the ref in scan stats and standalone job parameters.
- Compared observation times under the proof row lock and discarded stale packs. The proof
  lifetime starts when Git advertised the ref.
- Added PostgreSQL regressions for an older pack arriving after a revocation or a renewal.
  Updated the architecture and security docs and the changelog.

## Next step
After PR #246 merges, start #216 by adding Git pack tree extraction to the code analyzers.

## Open threads
- The dependency versions in #247 and #248 meet the two-week release-age rule on 2026-12-17.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on a 2-core dev machine. Set
  `TEST_DATABASE_URL` to a disposable PostgreSQL `*_test` database outside `make test`.
