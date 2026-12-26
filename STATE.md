# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-25 · **Branch:** `117-overlapping-root-domains` · **Issue:** #117 (Handle overlapping root domains without duplicate assets)

## Status

Implemented and verified #117 on branch `117-overlapping-root-domains`; PR open for review.

## Last task

- Documented most-specific active root ownership in ADR 0049 (`docs/adr/0049-overlapping-root-domains.md`),
  `docs/architecture.md`, `DESIGN.md`, and `CHANGELOG.md`.
- Added hostname-hierarchy helpers and `AssetReassigned` in `src/attacksurf/domain/assets.py`.
- Updated `src/attacksurf/services/assets.py` (`add_root_domain` deadlock-free locking, in-place
  subdomain promotion, archived-root subdomain merging, descendant adoption, and unified
  `_covering_root_domain`).
- Updated `src/attacksurf/services/scan_results.py`, `scanner_jobs.py`, and
  `static_references.py` to skip active nested roots before `discovered_limit`, reclaim
  archived-root descendants, skip reassigned check jobs without false auto-fixes, and respect
  active unverified nested roots.
- Added additive `enclosing_root_id`, `enclosing_root_value`, and `nested_roots` to
  `asset_views.py` / API v1 and rendered the relationship in `assets.html`, `asset_detail.html`,
  and `ui.add_domain` flash messages.
- Added unit and integration tests (including Postgres concurrency test) across domain,
  services, views, API, and UI.

## Next step

Monitor CI checks on the #117 PR and merge once approved.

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
