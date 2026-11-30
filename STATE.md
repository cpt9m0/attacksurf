# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-11-30 · **Branch:** `212-code-secrets` · **Issue:** #212 (Scan uploaded codebases for hardcoded secrets)

## Status
Implemented #212 (`gitleaks` sandbox analyzer image, `sandbox_tools/secrets.py`, `HmacSecretHasher`, `ScopeGuard` `repo` gate, `code.secrets.*` rules and `code.secrets` scanner, `analysis.code_scan` workflow, tests, and docs); running full verification gates before opening PR.

## Last task
- Built repo-root `Dockerfile.dockerignore` image builds (`scripts/build-sandbox-images.sh --write-lock`), `sandbox/images/gitleaks/` (v8.30.1, MIT, `NOTICE`), `sandbox_tools/secrets.py` (contract v1), `domain/secrets.py` + `infra/crypto.py` (`HmacSecretHasher`), `ScopeGuard` `repo` admission, `domain/rules/code.py`, `scanners/code/secrets.py` + `secrets_output.py`, shared `services/analysis_scans.py`, `services/code_scans.py`, `analysis.code_scan`, and integration/leak/container tests.

## Next step
Open PR for #212 (`Closes #212`), confirm CI checks + `@codex review` pass, squash-merge, then proceed to next Epic #67 Wave 1 issues (`#213` / `#214`).

## Open threads
- Epic #67 Wave 1 issues `#213`, `#214`, `#88`, `#90`, `#98`, `#93`–`#96` and blocked Wave 2–4 issues remain open.
- `sandbox-images.lock` remains `{}` and `compose.prod.yaml` runs no sandbox services until #215.

## Notes for the next agent
- Committed #212 fixtures never hold literal secrets; test AWS keys are generated at runtime (`AKIA` + 16 chars of `[A-Z2-7]`).
- Use `SCALE_BUDGET_SECONDS=180` for the full test suite on this 2-core dev machine.
