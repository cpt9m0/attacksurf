# 0041. Code triage payload and redaction refinements

- Status: accepted; amends [0037](0037-code-content-to-llms.md)
- Date: 2026-12-11

## Context

Implementing code finding triage (#99) against [ADR 0037](0037-code-content-to-llms.md) exposed two places where the original contract needed refinement:

1. **Where snippets come from.** ADR 0037 wrote that a snippet is "read from the artifact in the sandbox" when triage prepares its payload. By the time `ai.triage` runs after `finalize_scan`, `analysis.code_scan` has already deleted the repository artifact (`analysis_complete`, ADR 0035), and `worker-ai` has no access to `sandbox-launcher` or `analysis` storage. Meanwhile, the SAST analyzer (`code.sast`, #94) already captures and redacts a bounded (`≤10` line) `snippet` inside the sandbox and stores it in `Evidence.data`.
2. **High-entropy candidate selection.** ADR 0037 specifies checking every token of `≥20` characters over `[A-Za-z0-9+/=_-]` with Shannon entropy `≥3.5` bits/char (dropping snippets in the `3.0–3.5` band). Applied literally, ordinary repository paths (`src/app/handlers/users_view`) and snake_case or camelCase identifiers (`sha256_digest_for_payload`, `parseHttp2FrameHeader`) exceed `3.0–3.5` bits/char and would be redacted or cause nearly every code snippet to be dropped.

## Decision

- **Snippets come from stored SAST evidence.** `ai/triage.py` reads `snippet` entries from the finding's stored `Evidence.data` when `OrgSettings.ai_code_snippets` is enabled, strips them when it is off, and enforces ADR 0037's caps (`≤10` lines, `≤2,000` chars, `≤5` per finding, `≤40,000` chars per call). Secret, dependency, and CI/config findings carry metadata only (file paths, masked previews, `test_path`/`test_only`, `dev_only`/`direct`, advisories); `secret_hash`, `commit_sha`, and `sha256` keys are dropped from code evidence before sending.
- **Entropy candidates require mixed classes and non-identifier structure.** `ai/redaction.py` evaluates Shannon entropy on `≥20`-character `[A-Za-z0-9+/=_-]` tokens that contain both letters and digits and do not split cleanly into word/short-number path or identifier segments. Pure-letter or punctuation credentials are still caught by the `key = "value"` assignment rules, bearer/header rules, URL credential rules, and known token prefixes.
- **Prompt and cache separation.** Repository assets (`AssetType.REPO`) use `triage/v3` (`CodeTriageReply` / `CodeFindingTriage`), while domain, subdomain, IP, and URL assets continue using `triage/v2` (`TriageReply`). The `triage/v3` cache key includes `code_context_digest(code_snippets)`, and `triage_is_stale` rebuilds the key with `stored.code_snippets` so toggling the opt-in schedules re-triage without marking existing judgments outdated.

## Consequences

- `worker-ai` never touches repository archives or the sandbox, preserving ADR 0016/0035 isolation.
- Code triage snippets are readable to the model without relaxing fail-closed protection on ambiguous credential-like tokens.
- Adding context snippets around secret findings later remains an explicit follow-up (storing code around a secret in evidence is intentionally avoided today).
