# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `93-code-deps` · **Issue:** #93 (PR #231)

## Status
Blocked on missing Docker/BuildKit and GitHub credentials in this environment. All merge conflicts
with `origin/main` (`53ec79d`) and local Codex review findings are resolved and staged on
`93-code-deps`; `sandbox-images.lock` refresh, full DB/sandbox tests, push, GitHub `@codex review`,
and PR #231 merge remain.

## Last task
- Merged `origin/main` (`53ec79d`, including `#225` Repositories UI and `#227` production sandbox)
  into `93-code-deps` (`bf76573`) and resolved all 6 conflicts (`Dockerfile`, `compose.prod.yaml`,
  `docs/architecture.md`, `docs/development.md`, `tests/integration/services/test_repos.py`,
  `tests/unit/test_sandbox_compose.py`).
- Updated `services/repos.py` (`start_repo_rescan`) to queue all `CODE_SCANNERS`, updated
  `scripts/build-production-analyzers.sh`, `sandbox/images/osv-scanner/Dockerfile`, and
  `tests/e2e/production_sandbox_smoke.sh` to include `osv-scanner`.
- Addressed local `codex review` feedback: seeded initial OSV snapshot on `worker-passive` in
  `scripts/deploy.sh` (and documented it in `docs/deployment.md`), fixed UUIDv7 ordering assertions
  in `tests/integration/services/test_repos.py`, and rendered path-only dependency manifest
  locations in `services/repo_views.py` and `templates/components/code_findings.html`.

## Next step
On a host with Docker BuildKit (`moby/buildkit:v0.35.0` + QEMU `arm64`), PostgreSQL, and GitHub
auth (`gh` / git credentials): run `scripts/build-production-analyzers.sh --print-lock > sandbox-images.lock`,
verify `uv run pytest`, commit the staged merge, push `93-code-deps`, comment `@codex review` on
PR #231, confirm clean Codex review + green CI on the new head SHA, and merge PR #231 to `main`.

## Open threads
- `sandbox-images.lock` still holds only `binary-native` and `gitleaks` from `main`; regenerating
  it will add `osv-scanner` and refresh `gitleaks` (because `sandbox_tools/deps.py` changed
  `src/attacksurf/sandbox_tools/`).
- Pack-aware analysis remains #216; fetched Git packs cannot be rescanned by the archive analyzer.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full suite on a 2-core dev machine. For DB tests outside
  `make test`, point `TEST_DATABASE_URL` at a `*_test` database (`docs/development.md`).
- Chromium runs with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`.
