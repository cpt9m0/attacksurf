# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-27 · **Branch:** `32-sponsor-tier-amounts` · **Issue:** #32 (Connect GitHub Sponsors and Ko-fi accounts)

## Status

Issue #32 closed (GitHub Sponsors and Ko-fi live and verified); docs PR open on `32-sponsor-tier-amounts` adding tier amounts to `docs/sponsors.md`.

## Last task

- Verified live GitHub Sponsors profile (`@cpt9m0`, bio + Supporter/Backer/Company/Partner tiers), Ko-fi (`cpt9m0`), repo Sponsor button (`showSponsorButton: true` with both channels), and README badges, and closed #32.
- Documented the published monthly GitHub Sponsors tier amounts ($5 / $15 / $100 / $300) in `docs/sponsors.md`.

## Next step

Merge the `32-sponsor-tier-amounts` PR once CI is green. All open GitHub issues are currently closed; pick or file the next task from the open threads below.

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- On macOS, run `PATH="/opt/homebrew/opt/util-linux/bin:$PATH"` (keg-only `flock` for `tests/unit/test_backup_scripts.py`), `TMPDIR=/tmp` for `tests/unit/sandbox_proxy/test_server.py` (104-byte `AF_UNIX` path limit), and `SCALE_BUDGET_SECONDS=600` (max allowed) for full-suite pytest runs and `git push` (pre-push hook runs pytest).
