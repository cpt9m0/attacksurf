# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230 head `b756c51` has TDD fixes for the three Codex P2s from `61ab3ef`. Hosted Codex is
re-running on that SHA. `analyzer-lock` failed again (expected after `sandbox_tools` changes);
lock digests from CI are ready to commit/push.

## Last task
- Fixed quoted heredoc delimiters, ADD options before JSON, and multiline quoted YAML `run`.
- Resolved the three Codex threads; requested `@codex review` on `b756c51`.

## Next step
Push the lock refresh, wait for CI CLEAN + a clean hosted Codex marker on the final head, then
squash-merge PR #230.

## Open threads
- First production rollout needs `runsc`, an owned staging root, and pull access to the GHCR
  packages, including Trivy. See `docs/deployment.md`.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- GitHub write/`gh` for this repo is on `ubuntu@lili` (`100.107.90.84`); put
  `/home/ubuntu/.local/bin` on PATH before remote pre-push hooks (`uv`).
