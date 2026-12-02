# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-02 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230 reconciles repository config scanning with the repositories UI (#97) and
production sandbox (#215) now on `main`.

## Last task
- Repository uploads and rescans share the same sequential secrets and config workflow.
  The repository page summarizes only completed checks, including for pre-#95 scans.
- Added Trivy to the production build and digest lock. The production Compose smoke test
  waits for scan completion and checks for both config findings and redacted secret evidence.
- The eight Codex findings have focused regressions for coverage caps, redaction, CI parsing
  and archive roots, Docker heredocs, and Docker USER substitution.

## Next step
Verify archive upload and rescan in the Repositories UI (findings, completed clean state, and
failed scan state), then confirm hosted Codex and required CI on the exact PR head.

## Open threads
- First production rollout needs `runsc`, an owned staging root and pull access to the GHCR
  packages, including the new Trivy package. See `docs/deployment.md`.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on this 2-core dev machine and a dedicated
  `*_test` database for integration tests outside `make test` (`docs/development.md`).
- Chromium runs here with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`.
