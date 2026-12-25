# 0048. Cross-module AI risk chains and org-level exposure summary

- Status: accepted; extends [0030](0030-ai-exposure-summary.md), [0042](0042-ai-repo-risk-summary.md), and [0047](0047-ai-binary-risk-summary.md)
- Date: 2026-12-25

## Context

Issue #111 connects findings across DNS, website, code, and binary/mobile modules through the
organization's asset graph so compounding risks (such as a leaked repo API key referencing a
subdomain serving a component with a CISA KEV CVE) surface in one place.

Constraints carried forward from prior AI ADRs:

- **Deterministic grouping before AI.** Candidate grouping runs purely in Python without an LLM,
  making graph membership auditable, fast, and cheap to cache.
- **No hallucinated findings, assets, or links.** Every finding and asset ref in the output must
  resolve to real IDs inside the **same** deterministic candidate group; unknown and
  cross-component references are dropped before storage.
- **Minimal, redacted payload.** Zero raw evidence, zero code snippets, zero binary bytes, zero
  certificate/provisioning identities, and zero database UUIDs enter the prompt.
- **Advisory only.** Risk-chain analysis never creates, modifies, or closes findings, assets, or
  scans.

## Decision

1. **Deterministic candidate grouping (`src/attacksurf/domain/risk_chains.py`).**
   - Traverses strictly `{references, serves, resolves_to}` over active assets (`subdomain_of` and
     `cname_to` are excluded so an entire root domain never collapses into one component).
   - **Shared-IP supernode guard:** any `ip` asset with 0 active findings and `> 20` incident
     `resolves_to` edges is omitted from bridging edges so CDN/proxy IPs do not merge unrelated
     hosts.
   - Retains connected components with ≥ 2 active, non-suppressed findings across ≥ 2 distinct
     assets; iteratively prunes degree-≤1 nodes without findings while preserving bridge nodes.
   - Caps each candidate at 10 findings (module/asset round-robin so noisy assets cannot starve
     another module) and 15 assets (shortest-path bridge retention, discarding a candidate if no
     qualifying connected subgraph fits), and caps the global prompt at 10 candidates, 60 assets,
     and 40 findings. Multi-module components rank first.

2. **Prompt contract and validation (`src/attacksurf/ai/risk_chains.py`, prompt `risk_chains/v1`).**
   - Strict `OrgExposureSummary` reply model (`headline`, `summary`, up to 5 `CrossModuleRiskChain`
     items, `next_actions`) compatible with both Anthropic `transform_schema` and OpenAI
     `to_strict_json_schema`.
   - Every untrusted string passes through `ai/redaction.redact_text` (`redaction_count` recorded
     on `llm_usage`), `secret:<hex>` locations become `secret:<redacted>`, NUL-byte strings are
     dropped, and the JSON enters a single escaped `<scan_data>` block.
   - `graph_digest` hashes `prompt_version`, the canonical redacted payload, and the local
     ref-to-ID mapping (never sent to the provider) so replacing a finding whose redacted fields
     match still invalidates the cache.
   - `validate_org_risk_chains` drops unknown finding/asset refs, rejects chains spanning different
     candidate groups, requires ≥ 2 distinct findings across ≥ 2 distinct finding assets and ≥ 2
     valid assets from that same group, derives canonical `modules`, and deduplicates by
     `frozenset(finding_ids)`.

3. **Storage, worker task, caching, and triggering.**
   - Migration `0024` adds `org_exposure_summaries` (`TenantScoped`, unique per `org_id`,
     `graph_digest`, JSONB `summary`).
   - `ai.org_risk_chains` (`TrackedTask`, `mark_completed=False`, `services/risk_chains.py`) runs
     with zero-token skip when 0 candidates exist (clearing any stale summary) or when
     `(graph_digest, prompt_version, model)` matches unless `force=True`.
   - Coalesced to at most one in-flight job per org under an `Org` row lock (strict `Org` → `Job`
     lock order so concurrent triggers serialize cleanly); automatic enqueue cache checks honor
     `(graph_digest, prompt_version, model)` (deferring to the worker when `model` is omitted);
     refresh requests received while a job is `RUNNING` are preserved on the job and trigger a
     follow-up run after completion (and when the graph changed mid-run); `force=True` upgrades a
     `QUEUED` job. Automatically queued best-effort after domain, repo, and binary `ai.summarize`
     runs complete.

4. **UI, API, and read-time safety.**
   - Surfaced on `/dashboard` (`pages/_org_exposure_summary.html`, HTMX-polled while active,
     CSRF-protected Refresh button) and at `GET /api/v1/exposure-summary` /
     `POST /api/v1/exposure-summary/refresh`.
   - Hidden on `/dashboard` when an org has 0 candidates and no stored summary/job.
   - Read-time resolution drops any stored chain whose active, non-suppressed findings drop below
     2 across 2 distinct active assets, so fixed findings vanish immediately. `summary_views`
     applies that filtering to `view.summary` as well, and `GET /api/v1/exposure-summary` excludes
     raw stored `risk_chains` from `summary` so top-level `risk_chains` is the sole canonical list.

## Consequences

- Cross-module compounding risks across code, binaries, DNS, and websites appear automatically
  with clickable links to repositories, binaries, assets, and findings.
- Shared CDN IPs cannot blow up prompt sizes or invent spurious chains across unrelated hosts.
- Re-running after an unchanged scan costs zero LLM tokens.
