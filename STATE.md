# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-02 · **Branch:** `215-prod-sandbox` · **Issue:** #215

## Status
PR #227 enables the production archive and binary analysis sandbox. The #97 Repositories UI
is already on `main`. Production rollout still requires the pinned images and host prerequisites.

## Last task
- Merged the current `main` into the PR branch, retaining the production staging sweep on the
  passive worker so it can remove stale plaintext after interrupted analysis.
- Refreshed the Gitleaks image pin after #217 and #96 changed the analyzer inputs; the native
  analyzer is unchanged. The `analyzer-lock` job verifies both image digests.

## Next step
Confirm that Codex and required CI checks pass on the exact PR head before merging #227. After
merge, follow `docs/deployment.md` for the first production rollout.

## Open threads
- The first deploy needs registered `runsc`, an owned staging root, and access to the published
  GHCR analyzer packages. The deploy script leaves the previous release up if image pulls fail.
- Pack-aware analysis remains #216; fetched Git packs cannot be rescanned by the archive analyzer.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on this 2-core dev machine. For DB tests outside
  `make test`, point `TEST_DATABASE_URL` at a `*_test` database (`docs/development.md`).
- Chromium runs here with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`.
