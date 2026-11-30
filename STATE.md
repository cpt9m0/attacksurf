# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-11-29 · **Branch:** `102-native-binary-hardening` · **Issue:** #102 (PR #220)

## Status
Addressed PR #220 Codex review feedback (`ADR 0036`, RPATH safety evaluation before truncation, and Scan/Job row locking in `_prepare_run`); running verification gates before re-requesting `@codex review`.

## Last task
- Added `docs/adr/0036-binary-static-analysis.md` (amending ADRs `0016`, `0031`, `0035`) with cross-reference pointers.
- Updated `sandbox/images/binary-native/analyze.py` (`_collect_rpaths`) so `_is_unsafe_rpath` evaluates every raw and sanitized `DT_RPATH`/`DT_RUNPATH` entry before capping reported lists at `MAX_RPATH_ENTRIES`.
- Updated `src/attacksurf/services/binary_scans.py` (`_prepare_run`) to lock `Scan` and `Job` in ADR 0021 order (`FOR UPDATE`, `populate_existing`) and recheck terminal/finished/root-active state before setting `ScanStatus.RUNNING`.
- Added unit, sandbox container, and PostgreSQL two-connection race tests.

## Next step
Wait for CI + `@codex review` pass on PR #220, squash-merge `#220`, then plan and implement `#104` (Identify third-party components in native binaries and flag CVEs).

## Open threads
- Epic #68 issues #103, #105–#111 remain blocked on open Epic #67 issues (#92, #93, #96, #98, #100).
- `sandbox-images.lock` remains `{}` and `compose.prod.yaml` runs no sandbox services until #215.

## Notes for the next agent
- Committed #102 fixtures live in `tests/fixtures/binary_native/` (`tests/fixtures/binaries/` is guarded separately by `tests/binary_fixtures.py`).
- Use `SCALE_BUDGET_SECONDS=180` for the full test suite on this 2-core dev machine.
