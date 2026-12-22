# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-22 · **Branch:** `109-binary-ai-triage` · **Issue:** #109 (Extend AI triage to binary findings)

## Status

Done: `#109` (AI triage for native binary and mobile findings using prompt `triage/v4` and
`BinaryContext`) is committed and opened as a draft PR on branch `109-binary-ai-triage` (branched
from `main`). Live `make eval` still needs to run with `LLM_API_KEY` and `LLM_MODEL` configured in
`.env` before marking the PR ready and merging. `#107` / PR #261 is merged on `main`; `#108` /
PR #262 is on its own branch `108-binaries-ui`.

## Last task

- Added versioned prompt `src/attacksurf/ai/prompts/triage/v4.md` (pinned in `test_prompts.py`) with
  guidance for network-facing vs. local exploit mitigations, `debuggable` / `get-task-allow` in
  release vs. debug builds, intentionally public Firebase/Google Maps client keys vs. privileged
  secrets, and static-version CVE backport/SONAME caveats.
- Extended `src/attacksurf/ai/triage.py` with `BinarySliceSummary`, `BinaryComponent`,
  `BinaryContext`, `TriageBatch.binary_context`, `PreparedTriage.redactions`, `is_binary_asset()`,
  `prompt_version_for()`, `extract_binary_hints()` (decomposed helpers), `binary_context_digest()`,
  and `_prepare_binary_triage()` / `_BinarySanitizer` (drops raw/hash keys, strips `bytes` and
  NUL-byte strings, masks `secret:<hex>` locations, preserves `sha256:<64-hex>` asset values, runs
  `redact_text()` on all remaining strings, wraps in `scan_data_block()`).
- Enabled binary triage in `src/attacksurf/services/triage.py` (removed
  `Asset.type != AssetType.BINARY`, added `asset_context_digests()`, `binary_context_digests()`,
  `_binary_context_from_rows()` with batch-invariant hints, `usage.redaction_count` accounting
  without `ai.code_snippets_sent` audit rows) and switched `services/triage_views.py` and
  `services/finding_views.py` to `asset_context_digests()`.
- Extended `tests/eval/triage_cases.py`, added six binary eval fixtures under
  `tests/fixtures/ai/triage_eval/binary_*.json`, added unit/integration/end-to-end leak tests, and
  updated `docs/architecture.md`, `docs/security.md`, and `CHANGELOG.md`.

## Next step

Run `make eval` with a live LLM key configured in `.env`, record the model and per-case results on
the PR, verify CI and review, mark ready and merge, then start `#110` (AI risk summary + version
diff) once `#108` and `#109` are merged.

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
