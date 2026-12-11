# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-11 · **Branch:** `99-code-triage` · **Issue:** #99

## Status

Code finding AI triage (#99, ADR 0037, ADR 0041) is open in PR #251 on `99-code-triage`,
covering the `ai_code_snippets` org opt-in and migration `0023`, `ai/redaction.py`, prompt
`triage/v3` with `CodeTriageReply`, repo triage selection and `ai.code_snippets_sent` audit logs,
finding detail UI fields, and four code eval fixtures. Codex's triple-quoted literal redaction
review feedback has been addressed.

## Last task

- Added `OrgSettings.ai_code_snippets` (default off, admin-only, audited via
  `ai.code_snippets_enabled` / `ai.code_snippets_disabled`) and nullable `LLMUsage` snippet/redaction
  counts in migration `0023`.
- Implemented `attacksurf.ai.redaction` (`redact_text`, `redact_snippet`) and ADR 0041 documenting
  stored-evidence snippet sourcing and mixed-class entropy candidate rules.
- Added `triage/v3` (`CodeTriageReply`, `CodeFindingTriage`, `StoredTriage` code fields), payload
  caps/allowlisting, `ai.code_snippets_sent` auditing, finding panel UI fields, and unit,
  integration, leak-prevention, and eval harness tests.

## Next step

Check CI and Codex re-review on PR #251, run `make eval` against a configured LLM key in `.env`,
and merge PR #251.

## Notes for the next agent

- Deploy migration `0023` with the web and `ai` worker changes.
- `make eval` (`RUN_LLM_TESTS=1`) is opt-in and was not run without an active LLM key in `.env`;
  record the model and results in the PR.
- Use `SCALE_BUDGET_SECONDS=180` and a disposable `*_test` PostgreSQL database for the full test
  suite.
