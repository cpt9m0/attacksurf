# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `94-code-sast` · **Issue:** #94 (PR #232)

## Status
Merge conflicts with `origin/main` (including `#93` `code.deps`, `#95` `code.config`, `#97`
Repositories UI, and `#215` production sandbox) are resolved on `94-code-sast`, `sandbox-images.lock`
is regenerated with multi-arch digests for all 5 analyzers (`binary-native`, `gitleaks`, `opengrep`,
`osv-scanner`, `trivy`) via the CI-pinned `moby/buildkit:v0.35.0` builder, and all local checks
(`ruff`, `pyright`, `lint-imports`, full `pytest` + coverage) pass. Ready for CI verification and
review/merge on PR #232.

## Last task
- Merged `origin/main` into `94-code-sast` and resolved all 19 file conflicts across code, rules,
  sandbox catalog, profiles, services, tests, CI workflow, `NOTICE`, and docs so `code.secrets`,
  `code.config`, `code.deps`, and `code.sast` run together in `CODE_PROFILE` / `CODE_SCANNERS`.
- Wired `opengrep` / `code.sast` into the newer `main` files: `scripts/build-production-analyzers.sh`,
  `tests/e2e/production_sandbox_smoke.sh`, `tests/e2e/production_sandbox_smoke.py`,
  `tests/integration/services/test_osv_sync.py`, `tests/unit/sandbox_proxy/test_policy.py`,
  `tests/unit/test_sandbox_compose.py`, `docs/deployment.md`, `docs/architecture.md`, and
  `CHANGELOG.md`.
- Pinned the Dockerfile syntax frontend in `sandbox/images/opengrep/Dockerfile` to match the other
  production analyzers and updated `docs/scanners.md` rule count to 100.
- Regenerated `sandbox-images.lock` using the CI-pinned `moby/buildkit:v0.35.0` builder (all 5
  analyzers locked by multi-arch digest; `binary-native` matched the existing digest bit-for-bit).

## Next step
1. Monitor CI on PR #232 (`94-code-sast`), including `analyzer-lock` and `sandbox (runsc)`.
2. Address any review feedback and merge PR #232 to `main`.
3. After `publish-analyzers` runs on `main`, ensure `attacksurf-sandbox-opengrep` is made public
   in GHCR (see `docs/deployment.md`).

## Open threads
- After merging to `main` and `publish-analyzers` completes, verify `attacksurf-sandbox-opengrep`
  GHCR package visibility (see `docs/deployment.md`).
- Pack-aware analysis remains #216; fetched Git packs cannot be rescanned by the archive analyzer.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on a 2-core dev machine. For DB tests outside
  `make test`, point `TEST_DATABASE_URL` at a `*_test` database (`docs/development.md`).
- Chromium runs with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`.
