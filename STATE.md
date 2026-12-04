# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230 addresses the two Codex findings from `3996dcc` (non-IaC exclusion in `incomplete_coverage` and adjacent colons after quoted flow-mapping keys). Preparing to push, refresh `sandbox-images.lock` from CI, re-run hosted Codex review, and squash-merge to `main`.

## Last task
- Excluded known non-IaC lockfiles/tooling manifests and non-Kubernetes JSON files from `incomplete_coverage` rejection in `sandbox_tools/config.py`.
- Supported adjacent colons after quoted keys in YAML flow mappings (and top-level JSON workflows / multiline flow comments & escapes) in `sandbox_tools/ci_checks.py`.
- Added regression tests in `tests/unit/sandbox_tools/test_config.py` and `tests/unit/sandbox_tools/test_ci_checks.py`; updated `CHANGELOG.md`.

## Next step
Push the fix commit, refresh `sandbox-images.lock` from `analyzer-lock` CI output, confirm CI green + clean hosted Codex review on the final head, then squash-merge PR #230.

## Open threads
- First production rollout needs `runsc`, an owned staging root, and pull access to the GHCR
  packages, including Trivy. See `docs/deployment.md`.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- GitHub write/`gh` for this repo is on `ubuntu@lili` (`100.107.90.84`); put
  `/home/ubuntu/.local/bin` on PATH before remote pre-commit/pre-push hooks (`uv`).
- Lili has no local Postgres for pre-push; publish via a fresh temp clone + `gh` credentials
  after focused tests pass on the authoring host.
