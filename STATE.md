# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230 head was `9d6db5e` with UI QA complete and required CI green. Hosted Codex on that SHA
completed with a new P2 (quoted fake Dockerfile heredoc hid later `USER` instructions). Local fix
and regression test are in progress for push + re-review before merge.

## Last task
- Confirmed UI verification from t_931a783c still applies to published `9d6db5e`.
- Hosted Codex completed on `9d6db5e` with findings (`has_unresolved_findings=true`).
- Added quote-aware heredoc delimiter parsing in `sandbox_tools/docker_checks.py` and a regression
  test so `RUN echo "<<EOF"` cannot hide a later `USER root`.

## Next step
Commit and push the heredoc fix, resolve the outdated multiline-scalar Codex thread, request a
fresh `@codex review` on the new head, and squash-merge only after a clean hosted Codex receipt
and green required checks.

## Open threads
- First production rollout needs `runsc`, an owned staging root, and pull access to the GHCR
  packages, including Trivy. See `docs/deployment.md`.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- GitHub write/`gh` for this repo is on `ubuntu@lili` (`100.107.90.84`); local WSL has no `gh`.
- Full local tests need a dedicated PostgreSQL `*_test` database set to UTC and the project
  virtualenv on PATH; the migration CLI test invokes `alembic` as a subprocess.
