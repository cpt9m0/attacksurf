# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-25 · **Branch:** `main` · **Issue:** Dependabot PRs #266–#269

## Status

All 4 open Dependabot PRs (#266, #267, #268, #269) merged to `main` (following #111 / PR #271).

## Last task

- Squash-merged compose image bumps: PR #266 (`postgres:18` digest), PR #267
  (`cloudflare/cloudflared` 2026.12.0 → 2026.12.2), and PR #268 (`axllent/mailpit` v1.34 → v1.35).
- Merged `origin/main` into PR #269 (`python:3.15-slim` digest `b70a7fb` → `614f360` across all 9
  Dockerfiles) and refreshed `sandbox-images.lock` with the 7 multi-arch OCI digests verified by
  CI's `analyzer-lock` job.

## Next step

Pick the next open issue (#117 overlapping root domains, #115 asset tag editing, or #32 sponsorship
links) or address one of the open production/deploy threads below.

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` for `tests/unit/sandbox_proxy/test_server.py` (104-byte `AF_UNIX`
  path limit) and `SCALE_BUDGET_SECONDS=600` (max allowed) for full-suite pytest runs and
  `git push` (pre-push hook runs pytest).
