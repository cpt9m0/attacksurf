# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-17 · **Branch:** `259-deploy-target-script` · **Issue:** #259 (deploy with the
target commit's script)

## Status

Done: #259 (deploy each commit with its own deploy script) is ready to merge. #106 / PR #256 and
#257 / PR #258 are merged.

## Last task

- `scripts/deploy.sh` hands over to the target commit's copy of itself before any checkout, so a
  rollback can no longer leave an old script deploying a newer `compose.prod.yaml`.
- Added `tests/unit/test_deploy_script.py` (real git repositories, stubbed Docker), and updated
  `docs/deployment.md` and `CHANGELOG.md`.

## Next step

Implement `#107` (iOS IPA analysis: `Info.plist`, entitlements, `embedded.mobileprovision`,
`ats_disabled` / `ats_exceptions` / `get_task_allow` / `encrypted_binary`, deep links, and
framework analysis).

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- The first deploy that ships #259 is still performed by the old script on the host.
- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit, and note the two
  `gcc -Wl,--disable-new-dtags` tests in `tests/integration/sandbox/test_binary_native.py` target GNU
  `ld` on Linux.
- Use `SCALE_BUDGET_SECONDS=300` and a disposable `*_test` PostgreSQL database for the full test
  suite on local macOS.
