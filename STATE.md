# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-24 · **Branch:** `110-binary-ai-summary` · **Issue:** #110 (AI risk summary per binary or app scan)

## Status

Implemented locally on `110-binary-ai-summary` (branched from `origin/main` after PR #264 / `#109`
merged). Ready to verify, commit, and open a PR for `#110`.

## Last task

- Added `BinaryCapabilities`, `BinarySummary`, and `StoredBinarySummary` (`kind: "binary"`) in
  `src/attacksurf/ai/schemas.py`, prompt `src/attacksurf/ai/prompts/binary_summary/v1.md` (pinned in
  `tests/unit/ai/test_prompts.py`), and contract/sanitizer/validator in
  `src/attacksurf/ai/binary_summary.py`.
- Added `src/attacksurf/services/binary_summary.py` with tenant-scoped binary fact extraction,
  `triage/v4` staleness validation via `binary_context_digests`, and deterministic previous-version
  diffing across permissions, endpoints, components/SDKs, exported components, privacy SDKs, and
  open finding rules.
- Enabled `AssetType.BINARY` in `services/summary.py`, `services/summary_views.py`,
  `services/notifications.py`, `web/ui.py`, `web/api/v1.py`, `pages/_scan_summary.html`, and
  `pages/binary_detail.html`.
- Added ADR `0047-ai-binary-risk-summary.md`, updated `docs/security.md`, `DESIGN.md`, and
  `CHANGELOG.md`, and added unit, integration, and E2E tests.

## Next step

Open PR for `#110`, verify CI and review feedback, squash-merge, then start `#111` (AI risk chains
across all modules).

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
