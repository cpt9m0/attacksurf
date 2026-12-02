# 97 — Repositories UI: repo list, detail and code findings

Plan written before implementation (2026-12-01), on `main` = `cd304d5`, branch `97-repositories-ui`.

## Scope and dependency note

Issue #97 is the only `ui-touching` issue of Epic 67 (see `docs/plans/67-epic/`). Its execution-plan
dependencies (#88 fetch, #89 repo verification, #90 GitHub App, #93 deps, #94 SAST, #95 CI/IaC) are
not merged yet: today a repo asset can only come from an uploaded archive (#87) and the only code
scanner is `code.secrets` (#212). This change therefore builds the **surface** the later issues fill
in, without assuming their internals:

| Data the page needs | Source used now | What later issues add |
| --- | --- | --- |
| Source (upload / URL / GitHub) | derived from the normalized repo value (`upload/…` vs `host/owner/name`; `github.com` named GitHub) | #88/#90 create the assets; no page change |
| Last scanned revision | `Scan.stats["revision"]` (an archive SHA-256 today, a commit SHA for fetched repos) | #88 records the commit SHA in the same key |
| Verification | `AssetRow.verification` (`OwnershipState`), which already reads `verifications` rows for any asset type | #89 `VerificationMethod.REPO_FILE` writes those rows |
| Findings by category | rule-id family: `code.secrets.*`, `code.deps.*`, `code.sast.*`, `code.ci|docker|iac.*` | #93/#94/#95 register the rules; groups appear automatically |
| File locations | `Evidence.data["occurrences"]` (`path`, `line`, `test_path`), which `code.secrets` writes | #93/#94/#95 use the same occurrence shape |
| Languages | `Asset.details["languages"]` when a scanner records it | #93's manifest parsing |

A category with no findings is simply not rendered, so the page stays correct while categories are
still missing. Blob links are built only for `github.com`/`gitlab.com` at a 7–40 hex commit
revision: an uploaded snapshot has no forge to link to, and a non-forge host gets plain `path:line`.

## Expected behaviour (visual / interaction)

### `GET /repositories` — "Repositories"

- H1 `Repositories`, nav item between Assets and Scans, marked `aria-current` on the list and on
  repo detail (subpage).
- One row per `repo` asset (newest last-seen first is not meaningful here; value order like the
  Assets list), columns:
  - **Repository** — monospace link to the detail page; `archived` pill when inactive.
  - **Source** — pill: `Uploaded archive`, `GitHub`, `Cloned URL`.
  - **Last scan** — relative time + the revision as `Snapshot 9f86d081884` (archive digest) or
    `Commit 1a2b3c4`; `Never scanned` when no scan exists.
  - **Languages** — chips, `—` when the last scan recorded none.
  - **Open findings** — count + worst-severity badge + one chip per category that has active
    findings (`Secrets 2`, `Code patterns 1`); `None` when clean.
- Empty org: empty state "No repositories yet" / "Upload a codebase from the Assets page to scan it
  for hardcoded secrets." with an `Upload a codebase` primary link to `/assets`. The copy names only
  the scanner that runs today (`code.secrets`, #212), never checks that have not been built yet.
- Pagination at 25 per page. No filters (the set is small; Assets keeps the cross-type filters).

### `GET /repositories/<id>` — repo detail

- Breadcrumb `Repositories / <value>`; H1 monospace value, `archived` pill, and for fetched repos
  `ownership_badge`.
- Actions: `Rescan` primary button (plain POST form with CSRF) when a stored snapshot exists and no
  scan is running; `View running scan` link while one is queued/running; otherwise the button is
  absent and a muted line says why (no snapshot / archived).
- Meta `dl.meta`: Type (`Code repository`), Source, Uploaded file (mono, uploads only),
  Snapshot/Commit (mono short form, full digest in `title`), Last scan (relative + link to the scan),
  Open findings (count + badge), Tags.
- Fetched repo that is not verified: card "Ownership not verified" — "Scans of a fetched repository
  run only after its owner proves control of the source." (Uploads show no card: the uploader owns
  the bytes.)
- "Repository contents" card from the scan's observation: format, file count, total size
  (humanized), skipped entry count with up to 5 `path — reason` lines; muted note that the archive is
  never opened outside the analysis sandbox. No observation yet → "No manifest yet".
- Findings, one card per category, in fixed order **Secrets**, **Vulnerable dependencies**,
  **Code patterns**, **CI/CD & infrastructure**, **Other**; the title carries the active count, and
  a muted one-line description says why the group matters. Each finding block:
  severity badge, title (link to the finding), rule id in `<code>`, status pill, confidence, then a
  monospace list of `path:line` locations (linked to the forge blob at the scanned commit when
  possible), `(test or fixture path)` marker for test-path occurrences, and `+N more locations`.
- No findings at all: empty state — "No code findings yet" for a scanned repo, "This repository
  hasn't been scanned yet" before the first scan.
- "Recent scans" table (latest 5): queued time (link), status pill, revision, finished time.
- Every scan-derived string (repo value, paths, titles, evidence) stays autoescaped; the page has no
  inline script/style/`on*=` handlers (strict CSP).

### `POST /repositories/<id>/rescan`

Queues a fresh `code` scan of the stored snapshot and redirects (303, or `HX-Redirect` for HTMX) to
the repo page with a flash. Refusals, all as a flash + redirect, never a traceback:

- repo missing/foreign → 404;
- a scan of this repo is already queued/running → flash + redirect to that scan;
- no live snapshot (retention deleted it) → "No stored snapshot to rescan; upload the archive again.";
- hourly quota hit → the existing `ScanRateLimited` message.

## JSON

- `GET /api/v1/repositories?page=` → `{items, page, pages, total}` (same rows as the list).
- `GET /api/v1/repositories/<id>` → the detail: repo row, verification state, manifest, recent
  scans, and `groups` (category, label, findings with `locations`).
- `POST /api/v1/repositories/<id>/rescan` → `201` with the queued scan's detail; `409` when one is
  running (with `scan_id`), `429` over quota, `404` foreign/missing, `422` no snapshot.

## Tests

1. `tests/unit/services/test_repo_views.py` — pure helpers: category mapping, revision formatting,
   blob-URL building (forges, uploads, unsafe paths, non-hex revisions), location parsing bounds.
2. `tests/integration/web/test_repositories_ui.py` — real Postgres: list columns, detail grouping
   and `path:line`, blob link for a GitHub repo at a commit, no link for an upload, rescan creates a
   queued scan, rescan without a snapshot flashes and queues nothing, tenant isolation on page + JSON,
   CSP shape.
3. `tests/integration/web/test_route_security.py` — classify the six new routes and extend the
   seeded org with a repo so the tenant-isolation matrix covers them.
4. `tests/e2e/web/test_repository_layout.py` — Playwright, offline (rendered HTML + copy of
   `static/`): desktop and 390 px, light/dark: the detail page shows the "Secrets" group, the
   `app/config.py:12` location and no horizontal overflow; the list page shows the category chips.
5. `tests/unit/web/test_ui.py` — the repositories pages join `PAGES` (nav marking, no inline code).
6. `tests/e2e/web/ui_fixtures.py` + `scripts/capture_screenshots.py` — populated repo fixtures and
   two screens (`21-repositories`, `22-repository-detail`) for the PR's before/after evidence.

## Reproduction / verification commands

```bash
uv run ruff check . && uv run ruff format --check . && uv run pyright && uv run lint-imports
TEST_DATABASE_URL=… uv run pytest
RUN_WEB_E2E=1 uv run pytest tests/e2e/web -m web_e2e --no-cov
make screenshots
```
