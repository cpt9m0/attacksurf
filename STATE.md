# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230 local fixes for three Codex findings on `9f263e0` are ready to commit/push:
multiline flow `steps: [`, ADD `--checksum`, and `incomplete_coverage` rejection.
UI verification remains complete (t_931a783c); this change is scanner-only.

## Last task
- TDD fixes for Codex threads on head `9f263e0` (P2 flow steps, P2 ADD checksum, P1 skip coverage).
- Focused unit suites green: ci/docker/config + code_config (75 passed).

## Next step
Commit + push from authenticated lili checkout, refresh analyzer digests if `analyzer-lock`
fails, request `@codex review` on the new head, then squash-merge once CI CLEAN and Codex
marker shows no unresolved findings.

## Open threads
- First production rollout needs `runsc`, an owned staging root, and pull access to the GHCR
  packages, including Trivy. See `docs/deployment.md`.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- GitHub write/`gh` for this repo is on `ubuntu@lili` (`100.107.90.84`); put
  `/home/ubuntu/.local/bin` on PATH before remote pre-commit/pre-push hooks (`uv`).
