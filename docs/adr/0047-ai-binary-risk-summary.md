# 0047. AI risk summary per binary or mobile app scan

- Status: accepted; extends [0030](0030-ai-exposure-summary.md), [0036](0036-binary-static-analysis.md), and [0037](0037-code-content-to-llms.md)
- Date: 2026-12-24

## Context

Issue #110 adds a post-triage AI risk summary for binary and mobile app scans (`AssetType.BINARY`)
following binary triage (#109, `triage/v4`) and the Binaries UI (#108). Reviewers opening an
uploaded executable or mobile app want one concise brief: what the binary/app is, what it can do
(network, crypto, IPC, permissions), which privacy-relevant SDKs it embeds, the top risks linked to
real findings, what changed since the previous version, and prioritized next actions.

Constraints carried forward from ADRs 0030, 0036, and 0037:

- **Metadata and findings only — never binary bytes or disassembly.** Stored artifacts are never
  opened during summarization; only normalized scanner facts already stored in `Asset.details`,
  active outgoing asset links, and prioritized findings leave the process.
- **No PII or certificate identities.** Certificate `subject`/`issuer`/`sha256` and iOS
  provisioning-profile `name`/`team_name`/`team_identifiers`/`uuid`/`application_identifier` are
  excluded; signing summaries carry boolean and enum fields only.
- **No hallucinated finding references.** Every item in `top_risks` must resolve to a real active
  finding UUID observed in that scan; unknown and duplicate refs are dropped before storage.
- **No database migration or sandbox changes.** `Scan.ai_summary` stores the discriminated
  `StoredBinarySummary` (`kind: "binary"`) JSONB document alongside domain and repository
  summaries.

## Decision

1. **No `Scan.stats` inventory snapshot duplication.**
   Unlike repositories (where one `Asset` row mutates across commits/pushes), each binary build is
   keyed by its immutable `sha256:<digest>`. Reading `root.details` alongside scan-scoped
   `FindingObservation` rows avoids duplicating up to ~80 KiB of binary metadata into `Scan.stats`
   on every scan.

2. **What the model sees (`BinarySummaryInput` in `ai/binary_summary.py`, prompt `binary_summary/v1`).**
   No database IDs and no raw artifact content. Every untrusted string passes through
   `ai/redaction.redact_text` (recording `llm_usage.redaction_count` when non-zero) and
   `ai/untrusted.scan_data_block`:
   - `facts`: platform, format, display name, filename, package/bundle ID, version, arch summary,
     file size, 12-char short SHA-256, slice file types, derived `app_hints` / `build_hints`,
     boolean/enum-only `signing_summary`, compact `hardening_summary`, `build_metadata`,
     `frameworks`, `components` (with vulnerability flags), `privacy_sdks` (Android trackers +
     curated iOS analytics/ads/attribution/crash-reporting framework allowlist),
     `tracker_categories`, and structured `capabilities` (`network_libraries`, `crypto_libraries`,
     `ipc_signals`, `dangerous_permissions`, `other_permissions`, `total_permissions_count`,
     `linked_assets`, `external_references`, `mobile_posture`).
   - `version_diff`: deterministic diff against the previous version of the same app (resolved
     first by explicit `upload.previous_asset_id`, falling back to the latest earlier
     completed-scan binary matching `android.package` or `ios.bundle_id` in the same org; native
     executables without `previous_asset_id` are never guessed by filename). Captures added/removed
     permissions and dangerous permissions, endpoints (linked owned assets + `info_only` static
     references), added/removed/updated components and SDKs, exported components / URL schemes,
     privacy SDKs, and open finding count/rule deltas.
   - `rescan_changes`: `SummaryDiff` from `scan_views.parse_diff(scan.stats)` for same-build
     rescans.
   - `findings`: up to 25 active, non-suppressed findings observed in `scan_id` (`F1`..`F25`),
     ordered by current `triage/v4` priority (validated with `binary_context_digests` so `triage/v4`
     verdicts are never misclassified as stale) → adjusted severity → scanner severity.
   - Recursive sanitization drops `secret_hash`, `sha256`, `vuln_set_sha256`, `subject`, `issuer`,
     `bytes`, `raw_bytes`, `binary_bytes`, `content_b64`, `base64`, `disassembly`, `decompiled`,
     `strings_dump`, and `raw_strings`, omits `bytes` values and NUL-byte strings, and rewrites
     `secret:<hex>` locations to `secret:<redacted>`.

3. **What the model returns (`BinarySummary` in `ai/schemas.py`).**
   Strict pydantic model (`extra="forbid"`):
   - `headline` (≤ 200 chars), `overview` (≤ 600 chars),
   - `capabilities`: `{network, crypto, ipc, permissions}` (each ≤ 400 chars, `""` when absent),
   - `privacy_sdks` (≤ 600 chars, `""` when absent),
   - `top_risks`: up to 5 `{finding_ref, why}`,
   - `changes` (≤ 600 chars), `next_actions` (up to 5 items ≤ 200 chars).

4. **Validation, storage, and notifications.**
   - `validate_binary_summary` maps `top_risks` refs to real finding UUIDs from the input, dropping
     unknown and duplicate refs.
   - Stored in `Scan.ai_summary` as `StoredBinarySummary` (`kind: "binary"`).
   - `run_summary` enables `AssetType.BINARY`, does not apply domain `notable` tags, does not emit
     `ai.code_snippets_sent`, records `redaction_count` when non-zero, and feeds
     `notifications._summary_headline`.

5. **UI & API.**
   - Rendered via `pages/_scan_summary.html` on both `/scans/<scan_id>` and
     `/binaries/<binary_id>` (with HTMX polling while queued/running).
   - Exposed as `ai_summary` on `GET /api/v1/binaries/<binary_id>`.

## Consequences

- Every completed binary/app scan with AI enabled produces a grounded, version-aware risk brief
  without sending raw bytes, disassembly, or certificate identities to the LLM provider.
- Cross-module risk chains spanning DNS, web, code, and binaries remain deferred to #111.
