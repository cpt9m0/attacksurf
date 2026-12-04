# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230 head is `79300b8` (quoted-heredoc scanner fix published). UI verification from t_931a783c
still applies (scanner-only change after that). Hosted Codex is re-running on `79300b8`.
`analyzer-lock` failed because `sandbox_tools` changes shifted gitleaks/trivy digests — lock update
is staged for commit/push.

## Last task
- Published heredoc fix `79300b82cddb57977edaeb4f9114ea2aeef79306` to `origin/95-ci-iac`.
- Resolved both Codex review threads; requested `@codex review` on the new head.
- Captured CI-computed digests into `sandbox-images.lock` (gitleaks/trivy) so `--verify` matches.

## Next step
Commit and push the lock refresh, wait for required CI + a clean hosted Codex marker on the new
head (`status=completed`, both finding flags false, `commit_sha` matches head), then squash-merge.

## Open threads
- First production rollout needs `runsc`, an owned staging root, and pull access to the GHCR
  packages, including Trivy. See `docs/deployment.md`.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- GitHub write/`gh` for this repo is on `ubuntu@lili` (`100.107.90.84`); local WSL has no push
  credentials. Put `/home/ubuntu/.local/bin` on PATH before remote pre-push hooks (`uv`).
- Full local tests need a dedicated PostgreSQL `*_test` database set to UTC and the project
  virtualenv on PATH; the migration CLI test invokes `alembic` as a subprocess.
