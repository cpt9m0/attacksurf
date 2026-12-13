# 0042. AI risk summary per repository scan

- Status: accepted; extends [0030](0030-ai-exposure-summary.md) and [0037](0037-code-content-to-llms.md)
- Date: 2026-12-11

## Context

Issue #100 adds a post-triage AI risk summary for repository scans (`AssetType.REPO`) after code
finding triage (#99, ADR 0037 / ADR 0041). Reviewers opening a repository want one short brief:
what the repository is, where it is exposed, which secrets to rotate first, the top risks linked
to real findings, what changed since the prior scan, and concrete next actions.

The constraints follow ADR 0030 and ADR 0037:

- **Factual grounding without sending source code.** Repository summaries must describe the stack,
  entrypoints, and CI deployment targets from scanner-observed metadata only—never by sending
  raw source files, full `CMD`/`ENTRYPOINT` arguments, or code snippets.
- **No hallucinated finding links or misclassified secrets.** Every cited risk and secret-rotation
  item must point to a real active finding observed in that scan, and `secrets_to_rotate` must
  only reference secret findings (`code.secrets.*`).
- **Coexistence with domain exposure summaries.** `Scan.ai_summary` stores one JSONB summary per
  scan without needing a separate column or database migration.

## Decision

1. **Bounded analyzer inventory (contract v2, backward compatible with v1).**
   - `sandbox_tools/config.py` (`trivy` image, `CONTRACT_VERSION = 2`) emits a bounded
     `inventory` object over non-vendored files:
     - `languages`: top 12 languages inferred from file extensions, ordered by count descending.
     - `manifests`: up to 20 manifest, Dockerfile, workflow, and IaC paths.
     - `entrypoints`: up to 15 final-stage Dockerfile entries (`path`, up to 8 `EXPOSE` ports,
       and only the executable token of `ENTRYPOINT`/`CMD`—never arguments), inheriting ports
       and commands across named `FROM <stage> AS <alias>` derivations.
     - `ci_deploy_targets`: up to 15 GitHub Actions workflow jobs declaring an `environment` or
       matching a curated allowlist of deployment actions (`owner/repo` only).
   - `sandbox_tools/deps.py` (`osv-scanner` image, `CONTRACT_VERSION = 2`) emits up to 20
     `frameworks` matched from scanned packages across all 8 ecosystems (including clean
     non-vulnerable dependencies).
   - `config_output.py` and `deps_output.py` accept both `version: 1` and `version: 2`, storing
     `Asset.details["languages"]`, `Asset.details["repo_inventory"]`, and
     `Asset.details["deps_scan"]["frameworks"]` / `manifest_paths` within the 16 KiB
     `MAX_ASSET_DETAILS_BYTES` cap.
   - `analysis_scans._complete_analysis_job` and `scan_results.persist_scan_output` also snapshot
     the scan-specific inventory (`languages`, `repo_inventory`, `deps_scan` stack metadata,
     `files`/`total_bytes`, `history_scanned`, and `external_references`) onto
     `Scan.stats["repo_summary_inventory"]` so concurrent or subsequent rescans cannot drift an
     older scan's summary inputs.

2. **What the model sees (`RepoSummaryInput` in `ai/repo_summary.py`, prompt `repo_summary/v1`).**
   No database IDs and **no raw code snippets**. Every untrusted string (repo name, paths,
   commands, workflow names, finding titles, locations, and `triage/v3` rationales) passes
   through `ai/redaction.redact_text` and `ai/untrusted.scan_data_block`:
   - `repository`: `name` (upload filename or normalized `host/owner/name`), `source`, `revision`.
   - `facts`: `files`, `total_bytes`, `history_scanned`, `languages`, `ecosystems`, `frameworks`,
     `manifests` (≤ 20), `entrypoints` (≤ 15), `ci_deploy_targets` (≤ 15), `linked_assets`
     (active outgoing `RelationKind.REFERENCES` targets, ≤ 20), and `external_references`
     (`static_references.info_only`, ≤ 20).
   - `changes`: `SummaryDiff` from `scan_views.parse_diff(scan.stats)`.
   - `findings`: up to 25 active, non-suppressed findings observed in `scan_id` (`F1`..`F25`),
     ordered by current `triage/v3` priority → adjusted severity → scanner severity. Each
     includes `ref`, `rule_id`, `category`, `title`, `scanner_severity`, `location`, and current
     `triage` (`priority`, `adjusted_severity`, `false_positive_likelihood`, `rationale`,
     `likely_test_or_example`, `dev_dependency_only`).
   Because no code snippets leave the process, `ai.summarize` for repositories does not require
   `OrgSettings.ai_code_snippets` and does not emit `ai.code_snippets_sent`.

3. **What the model returns (`RepoSummary` in `ai/schemas.py`).**
   Strict pydantic model (`extra="forbid"`):
   - `headline` (≤ 200 chars), `overview` (≤ 600 chars), `exposed_surfaces` (≤ 600 chars, or `""`),
   - `top_risks`: up to 5 `{finding_ref, why}`,
   - `secrets_to_rotate`: up to 10 `{finding_ref, target, urgency}`,
   - `changes` (≤ 600 chars), `next_actions` (up to 5 items ≤ 200 chars).

4. **Validation & storage.**
   - `validate_repo_summary` maps `finding_ref` values to real finding UUIDs from the input,
     dropping unknown and duplicate refs, and additionally drops any `secrets_to_rotate` item
     whose input finding is not in the `"secrets"` category.
   - Stored in `Scan.ai_summary` as `StoredRepoSummary` with `kind: "repo"` alongside
     `prompt_version`, `provider`, `model`, and `generated_at`.
   - `run_summary` enables `AssetType.REPO` (leaving `AssetType.BINARY` skipped until #109),
     does not apply domain `notable` tags, and feeds `_summary_headline` for email digests.

5. **UI & API.**
   - Rendered via `pages/_scan_summary.html` on both `/scans/<scan_id>` and
     `/repositories/<repo_id>` (with HTMX polling while queued/running).
   - Exposed as `ai_summary` on `GET /api/v1/repositories/<repo_id>`.

## Consequences

- Every repository scan with AI enabled produces a concise, scanner-grounded risk brief without
  sending raw source code or secrets to the LLM provider.
- Updating `sandbox_tools/config.py` and `sandbox_tools/deps.py` requires regenerating
  `sandbox-images.lock` for `trivy` and `osv-scanner` before merging; v1 parser compatibility
  ensures older analyzer outputs and fixtures continue to validate cleanly.
