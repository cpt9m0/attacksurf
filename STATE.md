# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-24 · **Branch:** `110-binary-ai-summary` · **Issue:** #110 (AI risk summary per binary or app scan)

## Status

PR #270 is open on `110-binary-ai-summary`. Codex P2 review feedback has been addressed locally
with regression tests; awaiting CI/re-review and squash-merge.

## Last task

- Excluded macOS-only mitigations (`hardened_runtime`, `get_task_allow`) from iOS IPA
  `hardening_summary.missing_mitigations` in `src/attacksurf/services/binary_summary.py` to match
  `scanners/binary/native.py` and `services/binary_views.py`.
- Removed the SQL `.limit(MAX_BINARY_SUMMARY_ENDPOINTS)` from `_load_linked_assets` so version
  diffs compare complete endpoint sets before capping output; kept the prompt cap in
  `_build_capabilities`.
- Reused `_ios_permissions` in `_version_permissions` so iOS `background:<mode>` and notable
  `entitlement:<key>` changes appear in binary version diffs.
- Added regression tests covering all three fixes in
  `tests/integration/services/test_binary_summary.py`.

## Next step

Verify CI and Codex re-review on PR #270, squash-merge it, then start `#111` (AI risk chains
across all modules).

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` for `tests/unit/sandbox_proxy/test_server.py` (104-byte `AF_UNIX`
  path limit) and `SCALE_BUDGET_SECONDS=300` for full-suite pytest runs and `git push` (pre-push
  hook runs pytest).
