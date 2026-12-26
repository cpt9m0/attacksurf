# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-25 · **Branch:** `115-asset-tag-editing` · **Issue:** #115 (Add tag editing for assets)

## Status

Implemented and verified #115 on branch `115-asset-tag-editing`; PR open for review.

## Last task

- Added domain tag validation and helpers (`normalize_tag`, `normalize_asset_tags`,
  `parse_tag_input`, `MAX_TAG_LENGTH`, `MAX_ASSET_TAGS`, `NOTABLE_TAG`) in
  `src/attacksurf/domain/assets.py` and reused `MAX_TAG_LENGTH` in `infra/db/models.py`.
- Added transactional `services.assets.set_asset_tags` (`FOR UPDATE`, preserves AI-owned
  `notable`, audits `asset.tags_changed`), deterministic locking in `summary.apply_notable_tags`,
  `services.asset_views.list_tags`, and case-insensitive tag filtering.
- Added `PUT /api/v1/assets/<id>/tags`, CSP-safe inline HTMX tag editor
  (`pages/_asset_tags.html`, `GET`/`POST /assets/<id>/tags`, non-JS `?edit_tags=1`), clickable
  `.tag` links, `<datalist>` org tag suggestions on `/assets`, and token-only CSS.
- Updated `tests/integration/web/test_route_security.py` (including `PUT` support), added unit
  and integration tests (including Postgres lock serialization), patched `list_tags` in no-DB
  fixtures, and updated `DESIGN.md` and `CHANGELOG.md`.

## Next step

Monitor CI checks on the #115 PR and merge once approved.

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
