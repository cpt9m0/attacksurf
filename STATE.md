# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-05 · **Branch:** `89-repo-ownership-verification` · **Issue:** #89 (PR 1 of #92 completion)

## Status
PR 1 (#89: repository ownership verification via `.attacksurf-verify`) is implemented on branch
`89-repo-ownership-verification` and verified locally (lint, pyright, import-linter, unit +
PostgreSQL integration + Chromium E2E + real-container `sandbox-test`, and multi-arch
`sandbox-images.lock` rebuild).

## Last task
- Added stdlib-only Git v2 packfile reader (`src/attacksurf/sandbox_tools/git_pack.py`) and
  `.attacksurf-verify` sandbox entrypoint (`src/attacksurf/sandbox_tools/verify_repo.py`).
- Added minimal `sandbox/images/repo-verify/` image, `CATALOG` entry, CI/smoke/production build
  wiring, and regenerated `sandbox-images.lock` for all affected sandbox images.
- Added `VerificationMethod.REPO_FILE` and migration `0020_add_repo_file_verification.py`.
- Extended `services.verifications`, `services.ownership`, `infra.scope_guard`, `services.repos`,
  `services.repo_fetches`, new `services.repo_verification`, and worker tasks
  `fetch.repository` / `analysis.verify_repo` to gate public-URL repo scans on default-branch
  `.attacksurf-verify`, revoke immediately when removed, delete unverified artifacts, and keep
  DNS TXT hourly re-verification isolated to `DNS_TXT`.
- Updated `repository_detail.html`, `components/verification.html`, `services/repo_views.py`, and
  `web/ui.py` with the interactive repository ownership card and GitHub App verification status.
- Added unit, PostgreSQL integration, web UI, and real-container `repo-verify` sandbox tests, and
  updated `docs/architecture.md`, `docs/security.md`, `docs/development.md`, and `CHANGELOG.md`.

## Next step
Open/merge PR 1 (#89), then start PR 2 (#216: git-pack tree extraction across all 4 code
analyzers, reproducible `git` in `gitleaks`, history secret scanning with commit SHA and preserved
high severity, tree+history dedupe, known gaps UI, and closing #92).

## Open threads
- Pack-aware analysis and git history secret scanning remain #216 (PR 2).

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on a 2-core dev machine. For DB tests outside
  `make test`, point `TEST_DATABASE_URL` at a `*_test` database (`docs/development.md`).
- Chromium runs with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`.
