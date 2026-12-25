# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-25 · **Branch:** `110-binary-ai-summary` · **Issue:** #110 (AI risk summary per binary or app scan)

## Status

PR #270 is open on `110-binary-ai-summary`. All three rounds of Codex P2 review feedback have been
addressed locally with regression tests; awaiting push, Codex re-review, and squash-merge.

## Last task

- Round 1 (`5ddce3d`): excluded macOS-only mitigations from IPA hardening summaries, compared
  complete linked endpoint sets before capping version diffs, and reused `_ios_permissions` in
  `_version_permissions`.
- Round 2 (`84bcc67`): preserved relocatable ELF and 32-bit PE applicability exclusions in
  hardening summaries, returned complete privacy SDK inventories for version diffs, and populated
  Android SDK network/crypto capability libraries.
- Round 3: matched vulnerable native components by scanner identity/evidence (canonical slug +
  version set, vulnerable sorted first) and preserved complete version sets in `_version_components`
  / `_diff_components`.
- Added regression tests for all rounds in `tests/integration/services/test_binary_summary.py`.

## Next step

Verify CI and Codex green light on PR #270, squash-merge it, then start `#111` (AI risk chains
across all modules).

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
