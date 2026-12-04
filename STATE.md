# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-03 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230's repository UI QA passed locally. The validated fixes need to be pushed from an
account with write access; GitHub is still on `dad85dc`.

## Last task
- Chromium exercised archive upload, queued/running/completed progress, grouped findings and
  `path:line` evidence, Rescan deduplication, clean/failed scans, and the fetched Git-pack guard at
  phone, tablet, and desktop widths.
- Progress labels now distinguish queued from running, and the repository progress link works for
  both. Clean archive results explain how to upload updated code.
- Archive validation restores picker focus. HTMX polling keeps focus on the same job link.
  Browser and Postgres-backed regressions cover the fixes.

## Next step
Push the local UI fixes to `95-ci-iac`, request hosted Codex review on the new exact PR head, and
verify required CI before merging.

## Open threads
- First production rollout needs `runsc`, an owned staging root, and pull access to the GHCR
  packages, including Trivy. See `docs/deployment.md`. Local UI QA used real Gitleaks and Trivy
  wrappers in a fixture-only, networkless launcher; use the hosted runsc job for Compose parity.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- Full local tests need a dedicated PostgreSQL `*_test` database set to UTC and the project
  virtualenv on PATH; the migration CLI test invokes `alembic` as a subprocess.
