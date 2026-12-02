# 0037. Sending code- and binary-derived content to LLM providers

- Status: accepted; amends [0019](0019-llm-contract-and-config.md),
  [0029](0029-ai-triage-stage.md) and [0036](0036-binary-static-analysis.md)
- Date: 2026-12-01

## Context

`docs/security.md` promises that LLMs only see normalized findings and never raw uploads. Code
findings (#93 vulnerable dependencies, #94 SAST, #95 CI/IaC misconfigurations, #212 secrets,
#216 git history) are different from DNS or HTTP findings: the rule ID and a line number tell a
model very little. Whether `db.execute(f"... {user_id}")` is exploitable depends on the few lines
around it — is this a request handler or a test fixture, is the value attacker-controlled, is the
function reachable. The same is true for a secret: a key in `tests/fixtures/` and the same key in
`config/prod.py` deserve very different verdicts.

The forces at play:

- Code is the most sensitive thing the product ingests. A source file can embed live credentials,
  customer data, internal hostnames and business logic, and an LLM provider keeps what it is sent
  for as long as its policy allows.
- Org risk tolerance differs. A regulated tenant may not accept code leaving its control at all,
  while another tenant wants the better verdict.
- Comments and string literals are attacker-influenced input and the classic prompt-injection
  channel (AGENTS.md rule 8). Sending them widens that surface from "findings" to "source text".
- Binary analyses (ADR 0036) end with metadata and findings; the bytes themselves must never leave
  the sandbox.
- Every call is metered per org (#24), so the payload has to be bounded to stay predictable.
- #99 (code triage) and #100 (repository summary) cannot be implemented without a decision on each
  of these points, so the decision comes first and this ADR is its contract.

## Decision

### Per-org opt-in, default off, audited

- New `OrgSettings.ai_code_snippets` boolean, default **false**, admin-only on `/settings`
  (checked server-side, not only hidden in the template). It takes effect only when
  `ai_enabled` is true; it never enables AI on its own.
- Every change is audited in the same transaction with `ai.code_snippets_enabled` /
  `ai.code_snippets_disabled` (actor, old value, new value). `services.org_settings` exposes the
  value and `services.audit` records the change, like the other AI settings (#24).
- There is no instance-wide switch: accepting code egress is a tenant decision, not an operator
  one. An operator can still leave the instance `LLM_*` key unset.
- With the setting off, code findings are triaged exactly as today — rule, title, severity,
  location and the scanner's already-redacted evidence. Turning it on adds snippets, it does not
  gate triage.

### What may be sent

| data | allowed | cap |
| --- | --- | --- |
| finding metadata (rule ID, severity, confidence, CWE/advisory IDs) | always | as stored |
| file path | always, repository-relative (`src/app/db.py`) | 200 chars |
| line range | always | as stored |
| code snippet around the match | only with `ai_code_snippets` | ≤ 10 lines, ≤ 2,000 chars, ≤ 5 snippets per finding |
| snippets per call | only with `ai_code_snippets` | ≤ 20 findings and ≤ 40,000 snippet chars per call |
| binary metadata (format, arch, size, hashes, sections, mitigation flags) | always | as stored |
| embedded library names/versions and analyzer banner strings | always | as stored, capped by the analyzer |
| binary bytes, base64 of bytes, disassembly, decompiled output, full `strings` dumps | **never** | — |
| whole files, manifests unrelated to the finding, repository history/diffs | **never** | — |

A snippet is the finding's line range widened by at most three context lines on each side, read
from the artifact in the sandbox and cut to the caps above. Files that the analyzer skipped as
vendored, minified, generated or oversized produce no snippet (they produce no finding either). If
a finding's snippet cannot be produced — file missing, too large, decode failure — the finding is
sent metadata-only; a missing snippet never fails the call.

### Redaction runs before the prompt, and is mandatory

`ai/redaction.py` is a pure function applied to every snippet by the code that builds the payload,
not by a prompt template, so a new prompt cannot skip it:

- the secret patterns used by `scanners/code/secrets` (AWS/GCP/GitHub/Slack/Stripe-style keys,
  private-key blocks, JWTs, bearer headers) plus `key = "value"`/`token: value` assignments;
- high-entropy tokens: ≥ 20 characters over `[A-Za-z0-9+/=_-]` with Shannon entropy
  ≥ 3.5 bits/char;
- absolute home paths (`/home/<user>`, `/Users/<user>`) and email addresses;
- each hit is replaced in place with `<redacted:kind>`; the count is kept for the audit record,
  never the value.

If a token's entropy falls in the ambiguous band (3.0–3.5 bits/char) the whole snippet is dropped
instead of sent, so an unusual credential format fails closed. Redaction also applies with the
setting off: the scanner's stored evidence is already masked (#212), and this keeps one rule for
everything that leaves the process.

### Untrusted content and prompt injection

Every payload — snippets, file paths, commit messages, banner strings — enters the prompt only
through `ai/untrusted.scan_data_block`, escaped and capped, inside one `<scan_data>` JSON block
(AGENTS.md rule 8). File content is data: the system prompt says so, the schema does not accept
instructions from it, and the reply is validated against a pydantic schema with one corrective
retry. Code triage uses a new prompt version (`triage/v3`) so stored cache keys for `triage/v2`
stay valid.

### Binary-derived content

Only what the analyzer already produces may be sent: format/architecture, size, hashes, section
names and sizes, imported library names and versions, exploit-mitigation flags, bounded banner
strings, and its findings. The bytes, any encoding of them, disassembly and decompiled output stay
in the sandbox. This keeps ADR 0036's boundary: the LLM judges findings, it never receives the
artifact.

### Audit of what was sent

Each call that includes code snippets records, in the same transaction as its `LLMUsage` row:

- `llm_usage` gains nullable `code_snippet_count`, `code_snippet_chars` and `redaction_count`
  (0/NULL when snippets are off, so existing rows remain valid);
- one `audit_log` row `ai.code_snippets_sent` with
  `{"purpose", "scan_id", "finding_ids", "snippet_count", "chars", "redactions", "payload_sha256"}`,
  where `payload_sha256` hashes the exact `<scan_data>` block.

No snippet content is stored. The audit row proves which findings' code left the process and lets
an auditor verify a payload they already hold, without the database becoming a second copy of the
repository.

### Failure and budget behavior

A redaction or limits failure drops the affected snippet, never the call. Snippet characters are
ordinary prompt tokens: they count against the org's monthly budget and `LLMUsage` tokens like
everything else, so an org that turns snippets on sees the cost. AI stays off the scan's critical
path (ADR 0029): a refused or failed code-triage call marks its job, never the scan.

## Consequences

- #99 implements the setting, the redaction module, prompt `triage/v3`, the schema fields
  (`likely_test_or_example`, exploitability/reachability notes, `dev_dependency_only`,
  `fix_suggestion`) and the audit fields; #100 reuses the same payload rules for the repository
  summary and may only cite snippets that #99 already sent.
- The eval set gains code fixtures: a fake key under `tests/fixtures/` (likely false positive),
  the same shape in `config/prod.py` (high), SQL injection in dead code versus a request handler.
  A test asserts that a fixture secret never reaches the fake provider with snippets on or off.
- Cost per code finding rises with snippets on. The caps and the default-off setting make that the
  org's explicit choice; the monthly budget still applies.
- Residual risk: redaction is pattern- and entropy-based, so a novel credential format can slip
  through. That is why the setting defaults off, snippets are tiny, and the provider choice stays
  with the org. The ambiguous-entropy rule narrows the gap for unknown formats.
- Rejected: snippets always on (breaks the "never raw uploads" promise for tenants that do not
  accept it); metadata-only forever (triage quality on code stays near-useless); local-only triage
  (no provider parity, a second model stack to maintain); storing the payload for audit (makes the
  database a copy of customer source code).
