# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-27 · **Branch:** `117-overlapping-root-domains` · **Issue:** #117 (Handle overlapping root domains without duplicate assets)

## Status

PR #273 round-2 Codex review fixes applied on `117-overlapping-root-domains`; awaiting verification, Codex re-review, and merge.

## Last task

- Added per-org `pg_advisory_xact_lock` in `add_root_domain` (and `pg_advisory_xact_lock_shared`
  in `add_url_asset`) in `services/assets.py` so concurrent overlapping root registrations
  serialize before root rows exist and never adopt descendants from a stale snapshot.
- Replaced standalone `reclaim_archived_root_assets` with `reclaim_archived_parent=True` inside
  `record_assets` / `_asset_upsert_stmt` (`ON CONFLICT DO UPDATE`) so scan discovery and
  static-reference publication preserve strict global `(type, value)` lock order.
- Added Postgres concurrency regression tests in `test_root_domains.py` and
  `test_scan_results.py`, and updated ADR 0049 and `CHANGELOG.md`.

## Next step

Verify, push, re-run `@codex review` on PR #273, and squash-merge once Codex and CI are green.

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
