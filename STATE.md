# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-22 · **Branch:** `108-binaries-ui` · **Issue:** #108 (Binaries UI)

## Status

Done: `#108` (Binaries UI: binary list, detail, hardening matrix, mobile panels, version uploads,
rescan, and JSON API v1) is committed and open as a PR on branch `108-binaries-ui`. `#107` / PR
#261 preceded this work.

## Last task

- Added `GET /binaries`, `GET /binaries/<id>`, `POST /binaries/<id>/versions`,
  `POST /binaries/<id>/rescan`, and JSON API v1 endpoints (`GET /api/v1/binaries`,
  `GET /api/v1/binaries/<id>`, `POST /api/v1/binaries/<id>/rescan`).
- Extended `services/binaries.py` (`details["hashes"]` with `SHA-256`/`SHA-1`/`MD5`,
  `previous_asset_id` version linking with tag inheritance and identical-build rejection, and
  `start_binary_rescan`) and added `services/binary_views.py` batch-loaded read models.
- Added `Binaries` nav item (`binary` icon), "Open binary view" link on binary `asset_detail.html`,
  `pages/binaries.html`, `pages/binary_detail.html`, `pages/_upload_binary_version_form.html`,
  `components/binary_panels.html`, token-only styles in `app.css`, and screenshot targets
  `26-binaries`..`28-asset-detail-binary`.
- Updated `DESIGN.md`, `docs/security.md`, `README.md`, and `CHANGELOG.md`; added unit,
  integration, route-security, and Playwright E2E tests (`test_binary_layout.py`).

## Next step

Verify CI and Codex review on PR #262 and merge once clean, then start `#109` (AI triage for
binary & mobile findings) and `#110` (AI risk summary + version diff).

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
