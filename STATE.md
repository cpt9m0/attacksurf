# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-12 · **Branch:** `100-repo-risk-summary` · **Issue:** #100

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

- Addressed Codex review feedback on PR #252: preserved inherited `EXPOSE`/`ENTRYPOINT`/`CMD`
  inventory across named Dockerfile `FROM <stage>` derivations in `docker_checks.py`, and
  snapshotted scan-specific repository inventory onto `Scan.stats["repo_summary_inventory"]` in
  `analysis_scans.py` / `scan_results.py` so `services/summary.py` reads each scan's own facts.

## Next step

Update `sandbox-images.lock` from CI's `analyzer-lock` run (because `docker_checks.py` changed),
wait for CI and Codex re-review on PR #252, mark PR #252 ready for review, and merge.

## Notes for the next agent

- Because `src/attacksurf/sandbox_tools/docker_checks.py` changed in the review-fix commit,
  `sandbox-images.lock` will need its `moby/buildkit:v0.35.0` digests refreshed from CI's
  `analyzer-lock` job (or `scripts/build-production-analyzers.sh --print-lock`).
- `config_output.py` and `deps_output.py` accept both contract v1 and v2 payloads for zero-downtime
  rollout.
- Use `SCALE_BUDGET_SECONDS=180` and a disposable `*_test` PostgreSQL database for the full test
  suite.
