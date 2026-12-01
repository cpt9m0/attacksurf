# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-01 · **Branch:** `97-repositories-ui` · **Issue:** #97 (Repositories UI: repo list, detail and code findings)

## Status
Implemented #97, the only `ui-touching` issue of Epic 67: `services/repo_views.py` (repo list/detail
read model), `services.repos.start_repo_rescan`, the `/repositories` list and
`/repositories/<id>` detail pages with findings grouped by category and `path:line` forge links,
`POST /repositories/<id>/rescan`, `/api/v1/repositories*`, the `Repositories` nav item,
`components/code_findings.html`, `filesize` filter, DESIGN/CHANGELOG updates, and tests (unit,
integration service, integration web, route-security matrix, Playwright layout, screenshots).
Running the full verification gates before opening the PR.

## Last task
- Added repo fixtures to `tests/e2e/web/ui_fixtures.py` and moved the `browser`/`shell` Playwright
  fixtures into `tests/e2e/web/conftest.py`; `PLAYWRIGHT_CHROMIUM_ARGS` lets Chromium run in
  containers (`--no-sandbox --disable-dev-shm-usage`).
- New screens `21-repositories` and `22-repository-detail` in `scripts/capture_screenshots.py`.

## Next step
Open the PR for #97 (`Closes #97`) with before/after screenshots, run the codex review loop until
it passes, squash-merge, then hand the merged PR and affected routes/components to the visual QA
task (`t_ce6f45ae`).

## Open threads
- Epic #67's non-UI issues (#88–#96, #98–#100, #214–#217) are the other lane; #97 consumes
  `Asset.details["languages"]`, `code.deps|sast|ci|docker|iac.*` rule families and
  `VerificationMethod.REPO_FILE` when those land — no page change needed.
- `sandbox-images.lock` remains `{}` and `compose.prod.yaml` runs no sandbox services until #215.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full test suite on this 2-core dev machine.
- Chromium runs here with `PLAYWRIGHT_CHROMIUM_ARGS="--no-sandbox --disable-dev-shm-usage"`;
  `RUN_WEB_E2E=1 uv run pytest tests/e2e/web -m web_e2e --no-cov` passes (76 tests).
