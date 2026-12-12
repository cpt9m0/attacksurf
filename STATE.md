# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-11 · **Branch:** `100-repo-risk-summary` · **Issue:** #100

## Status

AI risk summary per repository scan (#100, ADR 0042) is implemented on `100-repo-risk-summary`,
extending `trivy` (`config` v2) and `osv-scanner` (`deps` v2) with bounded repository inventory,
adding `RepoSummary` / `StoredRepoSummary` (`kind: "repo"`), prompt `repo_summary/v1`, redacted
`RepoSummaryInput` with real finding ID and secret-only rotation validation, `ai.summarize`
support for `AssetType.REPO`, the AI risk summary card on `/repositories/<id>` and `/scans/<id>`,
and `ai_summary` on `GET /api/v1/repositories/<id>`.

## Last task

- Added `extract_dockerfile_inventory` (`docker_checks.py`), `extract_workflow_deploy_targets`
  (`ci_checks.py`), contract v2 `inventory` in `sandbox_tools/config.py`, and contract v2
  `frameworks` in `sandbox_tools/deps.py`, with v1/v2 backward-compatible parsers in
  `config_output.py` and `deps_output.py`.
- Added `RepoSummary`, `SecretRotationItem`, `StoredSecretRotation`, and `StoredRepoSummary` in
  `ai/schemas.py`, `ai/prompts/repo_summary/v1.md` (pinned in `test_prompts.py`), and
  `ai/repo_summary.py` (`build_repo_summary_messages`, `validate_repo_summary`).
- Enabled `AssetType.REPO` in `services/summary.py`, updated `notifications._summary_headline`,
  extended `services/summary_views.py`, updated `_scan_summary.html`, `repository_detail.html`,
  `web/ui.py`, and `web/api/v1.py`, and wrote ADR 0042, `DESIGN.md`, `CHANGELOG.md`, and tests.

## Next step

Regenerate `sandbox-images.lock` for `trivy` and `osv-scanner` using
`scripts/build-production-analyzers.sh --print-lock`, run `make eval` (optional, opt-in) and
`RUN_WEB_E2E=1` Playwright checks (after `uv run playwright install chromium`), and open/merge the
PR for #100.

## Notes for the next agent

- `sandbox_tools/config.py` and `sandbox_tools/deps.py` changed, so `sandbox-images.lock` must be
  regenerated before merging so CI's multi-arch digest check passes.
- `config_output.py` and `deps_output.py` accept both contract v1 and v2 payloads for zero-downtime
  rollout.
- Use `SCALE_BUDGET_SECONDS=180` and a disposable `*_test` PostgreSQL database for the full test
  suite.
