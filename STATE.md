# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-23 · **Branch:** `109-binary-ai-triage` · **Issue:** #109 (Extend AI triage to binary findings)

## Status

In progress: PR #264 (`109-binary-ai-triage`) is synced with `origin/main` (including `#108` / PR
#262 and `#263` / PR #265), and the Codex P2 review finding (stripping certificate
`subject`/`issuer` identities from binary triage evidence) is fixed. Waiting for CI and Codex
re-review before squash-merge.

## Last task

- Merged `origin/main` (`56441a2`, `#108` Binaries UI and `#263` public landing page) into
  `109-binary-ai-triage` and resolved conflicts in `CHANGELOG.md`, `docs/security.md`, and
  `STATE.md`.
- Added `"subject"` and `"issuer"` to `_BINARY_DROPPED_KEYS` in `src/attacksurf/ai/triage.py`
  (and updated `_BinarySanitizer`'s docstring) with unit and integration regression tests so
  certificate identities never reach the LLM.

## Next step

Once CI and Codex review are green on PR #264, squash-merge it and start `#110` (AI risk summary +
version diff), which is immediately unblocked now that `#108` is merged.

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` for `tests/unit/sandbox_proxy/test_server.py` (104-byte `AF_UNIX`
  path limit) and `SCALE_BUDGET_SECONDS=300` for full-suite pytest runs and `git push` (pre-push
  hook runs pytest).
