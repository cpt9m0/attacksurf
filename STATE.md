# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `93-code-deps` · **Issue:** #93 (PR #231)

## Status
Blocked on missing Docker/BuildKit, test PostgreSQL database, and GitHub credentials in this
environment. All 25 merge conflicts with `origin/main` (`847e88c`, including #225 Repositories UI,
#227 production sandbox, and #230 `code.config` / Trivy) are resolved and staged on `93-code-deps`,
and `ruff`, `pyright`, `lint-imports`, and 3,719/3,721 unit tests pass. Remaining blockers before
commit/push/merge: regenerate `sandbox-images.lock` (currently missing `"osv-scanner"`), run full
DB + sandbox tests, push to `origin/93-code-deps`, run GitHub `@codex review` until clean, and
merge PR #231.

## Last task
- Resolved the remaining merge conflicts with `origin/main` (`847e88c`) across code, tests, CI,
  build scripts, `NOTICE`, and docs so `code.secrets`, `code.config`, and `code.deps` run together
  in `CODE_PROFILE` / `CODE_SCANNERS`.
- Fixed `tests/integration/services/test_osv_sync.py` so `_run_code_pipeline` registers and executes
  all three `CODE_SCANNERS` (`code.secrets`, `code.config`, `code.deps`) with a clean `trivy`
  sandbox stub.
- Fixed `tests/e2e/production_sandbox_smoke.sh` so seeded `snapshot.json` updates `snapshot_id`
  alongside `synced_at`, and shortened the module docstring in `src/attacksurf/domain/rules/code.py`
  to satisfy `ruff` line-length limits.
- Verified `uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright` (0 errors),
  `uv run lint-imports` (9 kept, 0 broken), and `uv run pytest tests/unit` (3,719 passed, 29
  skipped, 2 expected failures on `sandbox-images.lock` missing `"osv-scanner"`).

## Next step
In an environment with Docker/BuildKit, PostgreSQL (`TEST_DATABASE_URL`), and GitHub credentials:
1. Run `scripts/build-production-analyzers.sh --print-lock > sandbox-images.lock` (using the
   CI-pinned `moby/buildkit:v0.35.0` builder) so all 4 analyzers (`binary-native`, `gitleaks`,
   `osv-scanner`, `trivy`) are locked by multi-arch digest.
2. Run full validations (`uv run ruff check .`, `uv run ruff format --check .`, `uv run pyright`,
   `uv run lint-imports`, `SCALE_BUDGET_SECONDS=180 TEST_DATABASE_URL=... uv run pytest`, and
   `make sandbox-test`).
3. Finish the merge commit, push `93-code-deps`, trigger `@codex review` on PR #231 until clean on
   the latest head, wait for green CI, and merge PR #231 to `main`.
4. After `publish-analyzers` runs on `main`, ensure `attacksurf-sandbox-osv-scanner` is made public
   in GHCR (see `docs/deployment.md`).

## Open threads
- After merging to `main` and `publish-analyzers` completes, verify `attacksurf-sandbox-osv-scanner`
  GHCR package visibility (see `docs/deployment.md`).
- Pack-aware analysis remains #216; fetched Git packs cannot be rescanned by the archive analyzer.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on a 2-core dev machine. For DB tests outside
  `make test`, point `TEST_DATABASE_URL` at a `*_test` database (`docs/development.md`).
- Chromium runs with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`.
