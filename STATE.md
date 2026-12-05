# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `main` · **Issue:** Dependabot PRs #238–#242

## Status
All 5 open Dependabot PRs (#238–#242) are resolved: `python:3.15-slim` is bumped to digest
`08a4c22` across the root and all 6 sandbox Dockerfiles, `sandbox-images.lock` is regenerated with
the CI-pinned BuildKit builder, and `.github/dependabot.yml` now groups Docker image updates and
ignores major PostgreSQL bumps.

## Last task
- Bumped `python:3.15-slim` from `65a65fc` to `08a4c22` in `Dockerfile` and all 6
  `sandbox/images/*/Dockerfile` files, superseding Dependabot PRs #239–#242.
- Regenerated and verified `sandbox-images.lock` across all 5 production analyzers using
  `moby/buildkit:v0.35.0@sha256:aa632b921ef07411d2cb77292cd34213d4f7b384001d6fceef1e1f25bf9752bb`.
- Updated `.github/dependabot.yml` to group `docker` updates (`docker-images`) and ignore
  `version-update:semver-major` for `postgres` in `docker-compose`, with unit tests in
  `tests/unit/test_sandbox_images.py`.
- Closed PR #238 (`postgres` 18 -> 19) because unattended CD cannot perform a major `PGDATA`
  upgrade safely without a planned backup/restore or `pg_upgrade` maintenance window.

## Next step
Pick up the next unblocked issue in epic #31 (e.g., #91 Fetch GitHub repositories and rescan on
push, or #99 Extend AI triage to code findings).

## Open threads
- Pack-aware analysis remains #216; fetched Git packs cannot be rescanned by the archive analyzer.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on a 2-core dev machine. For DB tests outside
  `make test`, point `TEST_DATABASE_URL` at a `*_test` database (`docs/development.md`).
- Chromium runs with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`.
