# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-23 · **Branch:** `109-binary-ai-triage` · **Issue:** #109 (Extend AI triage to binary findings)

## Status

In progress: PR #264 (`109-binary-ai-triage`) is open and the Codex P2 review finding (stripping
certificate `subject`/`issuer` identities from binary triage evidence) is fixed and pushed. CI,
Codex re-review, and live `make eval` with `LLM_API_KEY`/`LLM_MODEL` in `.env` remain before merge.

## Last task

- Added `"subject"` and `"issuer"` to `_BINARY_DROPPED_KEYS` in `src/attacksurf/ai/triage.py`
  (and updated `_BinarySanitizer`'s docstring) so certificate identities from
  `binary.android.debug_certificate` evidence and `BinaryContext` never reach the LLM, while
  non-identifying signing facts like `not_after` remain intact. DB evidence is unchanged.
- Added regression tests in `tests/unit/ai/test_triage_prompt.py` and
  `tests/integration/services/test_triage_jobs.py`.
- Updated `docs/security.md`, `docs/architecture.md`, `CHANGELOG.md`, and `STATE.md`.

## Next step

Verify CI checks and Codex re-review on PR #264, run live `make eval` with `LLM_API_KEY` and
`LLM_MODEL` in `.env` and record per-case results on the PR, then merge PR #264 and start `#110`
(AI risk summary + version diff) once `#108` and `#109` are merged.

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
