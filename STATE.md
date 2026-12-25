# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-25 · **Branch:** `110-binary-ai-summary` · **Issue:** #110 (AI risk summary per binary or app scan)

## Status

PR #270 is open on `110-binary-ai-summary`. Round 5 of Codex P2 review feedback has been
addressed locally with a regression test; awaiting verification, push, Codex re-review, and merge.

## Last task

- Round 1 (`5ddce3d`): IPA hardening exclusions, full endpoint diffs, iOS permission diffs.
- Round 2 (`84bcc67`): relocatable ELF & 32-bit PE exclusions, full privacy SDK diffs, Android SDK
  network/crypto capabilities.
- Round 3 (`774fbb9`): vulnerable component identity/evidence matching and multi-version diffs.
- Round 4 (`9415e9c`): iOS `mobileprovision` fallback / `explicit_get_task_allow=False`, iOS 10+
  ATS overrides, and Android `allow_backup=None` / `debug_overrides_user_cas` parity.
- Round 5: classified detected native networking and crypto components in capability facts via
  `_append_native_component_capability_libs`.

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
