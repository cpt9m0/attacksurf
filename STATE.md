# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-17 · **Branch:** `257-beat-memory-limit` · **Issue:** #257

## Status

Done: production `beat` memory limit raised to 512m (#257). #106 / PR #256 is merged.

## Last task

- `compose.prod.yaml`: `beat` `mem_limit` 256m -> 512m; regression test in
  `tests/unit/test_production_workers.py`.
- Production host: installed the pinned `runsc` and created the sandbox staging directory, the
  prerequisites in `docs/deployment.md` that had been blocking deploys since #215.

## Next step

Implement `#107` (iOS IPA analysis: `Info.plist`, entitlements, `embedded.mobileprovision`,
`ats_disabled` / `ats_exceptions` / `get_task_allow` / `encrypted_binary`, deep links, and
framework analysis).

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit, and note the two
  `gcc -Wl,--disable-new-dtags` tests in `tests/integration/sandbox/test_binary_native.py` target GNU
  `ld` on Linux.
- Use `SCALE_BUDGET_SECONDS=300` and a disposable `*_test` PostgreSQL database for the full test
  suite on local macOS.
