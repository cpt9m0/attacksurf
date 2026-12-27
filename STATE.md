# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-27 · **Branch:** `117-overlapping-root-domains` · **Issue:** #117 (Handle overlapping root domains without duplicate assets)

## Status

PR #273 Codex review feedback addressed, verified, and pushed on `117-overlapping-root-domains`.

## Last task

- Preserved `Scan -> Job -> Asset` lock ordering during restore-merges in `services/assets.py`
  (`_lock_for_root_add` / `_lock_merge_scans_and_jobs`) and skipped in-flight check jobs whose
  `job.asset_id` was rewritten by a merge in `services/scanner_jobs.py`.
- Extracted shared `reclaim_archived_root_assets` in `services/assets.py` and called it from
  both `services/scan_results.py` and `services/static_references.py`.
- Extracted `finding_materially_changed` in `domain/findings.py` and reused it in
  `_merge_asset_findings` so materially changed suppressed findings reopen on merge (ADR 0027).
- Added unit, integration, and Postgres concurrency regression tests covering all three findings
  and updated ADR 0049 and `CHANGELOG.md`.

## Next step

Wait for CI and Codex re-review on PR #273, then merge once approved.

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- On macOS, run `PATH="/opt/homebrew/opt/util-linux/bin:$PATH"` (keg-only `flock` for
  `tests/unit/test_backup_scripts.py`), `TMPDIR=/tmp` for `tests/unit/sandbox_proxy/test_server.py`
  (104-byte `AF_UNIX` path limit), and `SCALE_BUDGET_SECONDS=600` (max allowed) for full-suite
  pytest runs and `git push` (pre-push hook runs pytest).
