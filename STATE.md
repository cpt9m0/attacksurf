# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-22 · **Branch:** `263-public-landing-page` · **Issue:** #263 (Public landing page at `/` and dashboard at `/dashboard`)

## Status

Done: #263 is implemented on branch `263-public-landing-page` in worktree
`/Users/ali/Projects/attacksurf-263-landing` (branched off `main` at `74170fb`), PR #265 is open,
and the Codex P2 review comment on quickstart terminal prompt copying is fixed.

## Last task

- Moved the landing page quickstart `$ ` prompts out of DOM text nodes into
  `.terminal-prompt::before` (`content: "$ ";`) and marked the empty `.terminal-prompt` spans
  `aria-hidden="true"` so Copy (`copyField.copy()`) and manual selection exclude prompts while
  preserving visual rendering and strict CSP compliance.
- Added regression tests in `tests/unit/web/test_ui.py` and
  `tests/e2e/web/test_landing_layout.py` verifying copied commands omit `$ ` while `::before`
  renders `"$ "`.

## Next step

Review CI and merge PR #265 (optionally trigger `@codex review` on the updated commit).

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit, and note the two
  `gcc -Wl,--disable-new-dtags` tests in `tests/integration/sandbox/test_binary_native.py` target GNU
  `ld` on Linux.
- Use `SCALE_BUDGET_SECONDS=300` and a disposable `*_test` PostgreSQL database for the full test
  suite on local macOS.
