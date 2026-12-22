# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-22 · **Branch:** `263-public-landing-page` · **Issue:** #263 (Public landing page at `/` and dashboard at `/dashboard`)

## Status

Done: #263 is implemented on branch `263-public-landing-page` in worktree
`/Users/ali/Projects/attacksurf-263-landing` (branched off `main` at `74170fb`).

## Last task

- Added public `GET /` (`ui.landing` in `PUBLIC_ENDPOINTS`) with `layouts/public.html` and
  `pages/landing.html` using the dark-first **Surface Map Atlas** design
  (`data-default-theme="dark"`, full light-theme parity, strict CSP, zero external CDNs).
- Moved authenticated `ui.dashboard` from `GET /` to `GET /dashboard` (keeping login gate and
  `url_for("ui.dashboard")` redirects intact).
- Exposed `is_signup_open()` from `web/auth.py` so `/` adapts CTAs across signed-out open signup,
  signed-out closed signup, and signed-in states (with CSRF-protected `POST /logout`).
- Updated `theme.js` (`data-default-theme` fallback), `app.js` (cross-tab `storage` sync),
  `tokens.css` (new Atlas & terminal tokens + no-JS dark-default selector), `icons.svg` (6 Lucide
  symbols), `app.css` (tokens-only landing styles), and `layouts/auth.html` (brand link to `/`).
- Updated unit, integration, and E2E tests plus `scripts/capture_screenshots.py` for `/dashboard`
  and added `tests/e2e/web/test_landing_layout.py` and WCAG contrast assertions in
  `tests/unit/web/test_design_tokens.py`.

## Next step

Open/review/merge the PR for #263.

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
