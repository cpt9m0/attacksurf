# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-02 · **Branch:** `main` · **Epic:** #67 (codebase module)

## Status
Epic 67's two lanes have landed on `main`: the non-UI scanners/infra work (#88, #93–#98, #214–#217)
and #97, the only `ui-touching` issue — the **Repositories** list, the repository detail page that
groups code findings by category with `path:line` occurrences linked to the forge blob, and the
`Rescan` action (`services/repo_views.py`, `services.repos.start_repo_rescan`,
`/api/v1/repositories*`, `components/code_findings.html`, `filesize` filter, phone-nav fix).

## Last task
- Merged `main` into `97-repositories-ui` (5 commits: #224, #228, #233, #235, #236) and resolved the
  `services/repos.py` conflict by keeping both `add_repo_url` (#88) and `start_repo_rescan` (#97).
- Closed the Codex loop on PR #225 (10 P2 threads): display-cap counts, empty-state status gating,
  DB-side latest evidence, upload/rescan lock order, two active uploads, fetched-pack rescan refusal,
  source-suppression metadata, scanner-capped locations, the fetched-pack empty state, and a
  clean-scan message limited to `code.secrets` — the only code scanner that runs today.
- Gates green: ruff, format, pyright, lint-imports, pytest (4,661 passed, 93.4% coverage) and
  `web-e2e` (84 passed). Screenshots regenerated for the repositories list and added for the
  clean-scan detail state (`docs/images/97-repositories/`).
- PR #225 squash-merged.

## Next step
Start #215 (sandbox services in `compose.prod.yaml`, `sandbox-images.lock`) or the next open Epic 67
issue from the [execution plan](docs/plans/67-epic/67-epic-execution-plan.md).

## Open threads
- `sandbox-images.lock` stays `{}` and `compose.prod.yaml` runs no sandbox services until #215.
- The repo detail page consumes `Asset.details["languages"]`, the `code.deps|sast|ci|docker|iac.*`
  rule families and `VerificationMethod.REPO_FILE`; a new family shows up with no page change.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full test suite on this 2-core dev machine.
- Chromium runs here with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`;
  `RUN_WEB_E2E=1 uv run pytest tests/e2e/web -m web_e2e --no-cov` covers the layout tests.
- DB tests: `make test` (dev compose sets `TEST_DATABASE_URL`); outside compose point it at a
  `*_test` database as described in `docs/development.md`.
