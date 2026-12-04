# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230 had CI CLEAN on `61ab3ef` but hosted Codex completed with 3 new P2s. Local TDD fixes
(quoted heredoc delimiters, ADD options before JSON, multiline quoted YAML `run`) are ready to
commit/push; `sandbox-images.lock` will need a refresh after the next analyzer-lock rebuild.

## Last task
- Confirmed UI QA from t_931a783c still applies (scanner-only changes since `9d6db5e`).
- Fixed Codex P2s with RED→GREEN tests in `test_docker_checks.py` / `test_ci_checks.py`.

## Next step
Commit and push the scanner fixes, refresh `sandbox-images.lock` from CI digests if needed,
resolve the three Codex threads, request `@codex review` on the new head, and squash-merge only
after a clean hosted Codex receipt and green required checks.

## Open threads
- First production rollout needs `runsc`, an owned staging root, and pull access to the GHCR
  packages, including Trivy. See `docs/deployment.md`.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- GitHub write/`gh` for this repo is on `ubuntu@lili` (`100.107.90.84`); put
  `/home/ubuntu/.local/bin` on PATH before remote pre-push hooks (`uv`).
- Full local tests need a dedicated PostgreSQL `*_test` database set to UTC.
