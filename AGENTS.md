# AGENTS.md

Instructions for AI coding agents (Claude Code, Codex, Cursor, Copilot, etc.) working on this repo.
Humans: read `docs/` first; this file is the condensed rulebook.

## Project

**attacksurf**: AI-powered attack surface management (ASM) web app. Users register assets
(domains first; later IPs, websites, codebases, binaries), scanners find issues, an LLM triages
them. Defensive tool: it must never become an attack tool.

- **Start every session by reading `STATE.md`**: it says where work stopped and what's next.
- Roadmap: GitHub epic issue #31. Each issue lists its dependencies; respect the order.
- UI work follows `DESIGN.md` (design system: tokens, components, patterns).
- Architecture: `docs/architecture.md`. Decisions: `docs/adr/`. Read the relevant ADR before
  changing anything it covers. Changing a decision means writing a new ADR.

## Stack

Python 3.12+ · uv · Flask (app factory, blueprints) · Jinja + HTMX + Alpine.js · SQLAlchemy 2.0 +
Alembic · PostgreSQL · Celery + Redis · pydantic / pydantic-settings · Anthropic + OpenAI-compatible
LLM providers (official SDKs, no LiteLLM) · Docker Compose on a single VPS.

## Layout

```
src/attacksurf/   application code (src layout, import name `attacksurf`)
  app.py          create_app() factory (re-exported from attacksurf/__init__.py)
  config.py       Settings (pydantic-settings) + get_settings(); the only place env is read
  web/            Flask blueprints: ui (HTMX pages) + api/v1 (JSON); templates/, static/
  services/       use cases: one verb function per action (register_user, start_scan, ...)
  domain/         entities, enums, value objects, events. NO Flask/SQLAlchemy/SDK imports
  scanners/       scanner plugins grouped by target type (dns/, ip/, web/, code/, binary/)
  ai/             providers/, prompts/ (versioned templates), triage, summaries
  infra/          logging (structlog + request IDs), db, queue (Celery), storage, scope_guard,
                  dns, public_suffix, safe http client, crypto, sandbox (launcher client)
  workers/        Celery task entrypoints (thin, call services)
  sandbox_proxy/  Docker socket guard (ADR 0016); isolated from the app by import-linter
  sandbox_launcher/  sandbox launcher service (ADR 0016): API (`server.py`), run supervision
                  (`runner.py`), proxy client, analyzer catalog, artifact resolver, create-body
                  builder, capped stdout reader; isolated by import-linter
  sandbox_tools/  code that runs inside analyzer images (ADRs 0017/0039): archive and Git pack
                  extraction, binary format detection, and repository analyzer wrappers.
                  Standard-library Python only (a test; import-linter keeps the app and its
                  dependencies out), never imported by the app. Git history runs in the
                  gitleaks image with service-owned config and no network.
tests/            pytest; mirrors src/attacksurf/ structure (unit/, integration/, e2e/)
docs/             architecture, ADRs, development, security, conventions
```

All layer packages exist; add modules inside them as issues need them. Layer rules are
machine-checked by import-linter (contracts in `pyproject.toml`, run `uv run lint-imports`, also a
pre-commit hook and in CI).

## Commands

```bash
uv sync                                  # install (never pip install)
cp .env.example .env                     # local config (all settings: src/attacksurf/config.py)
make up / make down / make test          # dev Compose stack; up builds + migrates before starting apps
make migrate                             # alembic upgrade head (in compose); new migration: make revision id=0002 m="..."
sudo make deploy                         # prod, root-only: deploy origin/main (or SHA=<sha>); docs/deployment.md
uv add <pkg> / uv add --dev <pkg>        # add deps (never edit lockfile by hand)
uv run flask --app attacksurf run --debug
uv run pytest                            # tests + coverage (fails under 80%)
make eval                                # AI triage eval set against the LLM in .env (opt-in, real calls, never CI)
make sandbox-images / make sandbox-test  # fixture image / sandbox tests with real containers (docs/development.md)
uv run ruff check --fix . && uv run ruff format .
uv run pyright
uv run pre-commit install                # once: git hooks (pre-commit, commit-msg, pre-push)
uv run pre-commit run --all-files        # all hooks: ruff, import-linter, hygiene, gitleaks
uv run lint-imports                      # layer rules only
make audit                               # pip-audit CVE check against locked deps
```

Git hooks run ruff + gitleaks on commit, check the commit message, and run pyright + pytest on
push. The pytest hook resolves `TEST_DATABASE_URL` itself (shell, then `.env`, then a `_test`
name derived from `.env`'s `DATABASE_URL`, then the local default) and stops if that database is
unreachable, so it never passes by skipping DB tests. CI (`.github/workflows/ci.yml`) runs the
same checks plus `web-e2e`, `sandbox (runsc)`, `audit`, a compose smoke test, and the PR-title check. New service or env var? Update
`compose.yaml` and `.env.example` too.
**Never bypass hooks (`--no-verify`) or weaken CI to get green**: fix the cause.

**Definition of done for any change:** ruff check, ruff format, pyright and pytest all pass
locally, coverage ≥ 80% overall, new code has its own tests, **and the "Keep the project in
sync" rule below is satisfied**. Do not claim done without running them.

## Architecture rules (enforced in review)

1. **Layers point inward:** `web`/`workers` → `services` → `domain`. `infra` and `scanners`
   implement interfaces the services use. `domain` imports nothing from the other layers.
2. **Thin routes, thin tasks:** routes and Celery tasks parse input, call one service, render or
   return. Business logic lives in `services/`. Tasks: `@app.task(base=TrackedTask,
   name="<queue>.<task>")` taking `org_id` + `job_id` kwargs; enqueue via `services.jobs.create_job`
   (commits, then sends through the `TaskQueue` port); pipeline batches use
   `services.jobs.enqueue_workflow` + `PipelineQueue` (also commit before publish).
   Raise `TransientJobError` to retry
   (ADR 0010). Only `JobError` messages are stored/shown, so keep them free of secrets/evidence.
   AI tasks (`ai.*`) use `TrackedTask`, never `PipelineTask`, and are queued after the scan
   completes, so an AI failure never fails a scan (ADR 0029).
3. **Never run scans or LLM calls inside a web request.** Enqueue a Celery task, return a job ID,
   poll with HTMX.
4. **Every tenant-owned row has `org_id`** (model inherits `TenantScoped`), and every query is
   scoped by it via `infra/db/tenancy` (`scoped()`, `get_scoped()`). No cross-org reads, ever.
   Each new endpoint gets a tenant-isolation test. (`vuln_cves`, `vuln_cpe_ranges`, and
   `vuln_sync_state` are global read-only reference tables — explicit exception alongside
   `orgs`/`users`.)
5. **Scanners are plugins** (`@register_scanner`) that return normalized pydantic output. They
   never write to the DB directly; the pipeline persists. Contracts: `domain/scanners.py`;
   references use `(type, value)`, not row IDs. Scanner tasks persist data + completed job
   atomically before returning a chord receipt; never return evidence through Redis (ADR 0011).
   Per-asset metadata and lifecycle claims go through `ScanOutput.observations`
   (`AssetObservation`): details merge top-level into `Asset.details`, are capped, carry an
   `observed_at` marker so stale observations cannot replace newer ones, and only discovered
   assets can be deactivated (ADR 0025).
6. **All outbound network traffic from scanners goes through ScopeGuard and its adapters**
   (`infra/scope_guard.py`; ADRs 0013/0026). Scanners use `ctx.runtime.dns` / `ctx.runtime.http`
   and the grant-gated `authoritative`, `zone_transfer` and `rdap` adapters only, never raw
   `requests`/`httpx`/sockets/dnspython (a test enforces it), and declare a `ScannerGrant`
   (public data services, the target for verified active checks, or the capability flags).
   Active checks (target HTTP, zone transfer) require verified ownership. Flaky public sources
   may use `ctx.runtime.cache` (namespaced, bounded, fail-open; public source data only, never
   findings/evidence/tenant data) and raise `TransientJobError` for Celery's retry/backoff;
   wildcard zones are returned in `ScanOutput.wildcard_zones` and persisted as
   `Asset.details["wildcard"] = true`.
7. **LLMs judge, scanners detect.** AI never invents findings, never auto-closes them, and only
   sees normalized findings. All LLM output is schema-validated (pydantic).
8. **Scan-derived content is untrusted:** escape in templates (never `|safe` on it), and put it in
   prompts only through `ai/untrusted.scan_data_block` (escaped, capped JSON in `<scan_data>`;
   prompt-injection defense).
9. **UI under a strict CSP:** no inline `<script>`, `style=`, `on*=` handlers or Alpine inline
   expressions; JS goes in `static/js/app.js` (`Alpine.data`), styles use `tokens.css` variables.
   Routes render with `web.rendering.render_page()`; reusable markup is a macro in
   `templates/components/`.
10. **Auth by default:** every route requires login unless listed in `web.auth.PUBLIC_ENDPOINTS`;
   admin-only routes add `@require_role(Role.ADMIN)`; forms include `csrf_field()`. Act in
   `current_user.session_user.org_id`, never an org ID from the request.

## Code conventions

- Full type hints; pyright clean. Prefer `dataclass`/pydantic models over dicts across boundaries.
- Small, pure functions; explicit over clever. No speculative abstractions: build what the
  current issue needs.
- Names: services are verbs (`start_scan`), rule IDs are dotted (`dns.email.dmarc_missing`).
- Config only via `Settings` (`attacksurf.config`), never `os.environ`. New setting = field +
  `.env.example` entry + test. Secrets (incl. URLs that can embed passwords) are `SecretStr`;
  call `.get_secret_value()` only where the value is used (e.g. opening a connection).
- `attacksurf/__init__.py` re-exports `create_app` lazily; keep it that way so importing an inner
  layer never loads Flask (a test enforces it).
- Logging via structlog with context (org_id, scan_id, job_id). Never log secrets, tokens,
  API keys, or full scan evidence.
- Errors: raise domain-specific exceptions in services; map them to HTTP responses in `web/`.
- Services: verb functions taking a `Session` (plus adapters via `domain` protocols); they
  commit once per use case and record security-relevant actions with `services.audit.audit()`
  in the same transaction. See `services/accounts.py`. Building blocks that use cases compose
  (e.g. `services.assets.record_asset`) don't commit and say so in their docstring.
- Comments explain *why*, not *what*. No commented-out code.
- DB schema changes only through Alembic migrations (see `.claude/skills/db-migration`).

## Testing

- pytest, Arrange/Act/Assert, one behavior per test, descriptive names (`test_<unit>_<behavior>`).
- Web unit tests: `auth_client` / `login_as(client, make_session_user(role=...))` fake the
  logged-in user (`tests/conftest.py`); DB-backed flows use `db_app`
  (`tests/integration/conftest.py`). POSTs need a CSRF token from a rendered form.
- Browser layout tests live in `tests/e2e/web/` (marker `web_e2e`): opt-in with `RUN_WEB_E2E=1`
  after `uv run playwright install chromium`; they render the real pages to disk and measure them
  in Chromium, with no server and no database.
- Build settings with `tests.helpers.make_settings(...)`: it ignores `.env` **and** OS env, so
  tests are hermetic. Tests of env loading use `settings_from_env()` with the `clean_env`
  fixture. Use the `app` / `client` fixtures from `tests/conftest.py`.
- DB tests go in `tests/integration/` and use `db_session` (rolled back per test); they need
  `TEST_DATABASE_URL` (a `*_test` database; `make test` sets it). Real Postgres, never SQLite.
- **No live network in tests.** Mock DNS/HTTP/LLM with fixtures (recorded responses in
  `tests/fixtures/`). LLM tests use `tests.fakes.FakeLLMProvider`; real-provider calls are
  marked `llm_live` and run only with `RUN_LLM_TESTS=1`, never in CI.
- Coverage gate: 80% minimum (configured in `pyproject.toml`). Don't game it: test behavior,
  including error paths and security checks.
- Bug fix ⇒ regression test first.

## Security (non-negotiable)

- No exploitation, brute forcing, DoS, or scanning of unverified targets for active checks.
- Block private/link-local/metadata IP ranges for any outbound request (SSRF).
- Secrets: env vars or encrypted in DB (org API keys). Never commit `.env`, keys, or tokens.
  Never print them in logs, errors, or UI.
- Uploaded codebases/binaries are never executed, parsed or extracted by the app or a worker
  (only leading bytes are sniffed, and a binary is hashed); analysis runs sandboxed. Upload use
  cases share `services.uploads.store_and_queue_analysis`. A new upload route adds its
  endpoint and form partial to `web.uploads.UPLOAD_ENDPOINTS` (body ceiling before CSRF, rate
  limit, in-place form errors).
- New dependency? Check it's maintained and widely used; prefer stdlib. Pin via `uv.lock`.
- See `docs/security.md`.

## License

AGPL-3.0-or-later. Keep the "Source code" link in the UI footer (AGPL §13). Only add
dependencies with AGPL-compatible licenses (MIT, BSD, Apache-2.0, LGPL, GPL-3.0, AGPL-3.0);
never copy code from incompatible or unlicensed sources.

## Keep the project in sync (after every task)

The codebase changes fast; stale instructions mislead the next agent. At the end of **every**
task (feature, fix, refactor, docs, config) run the `finish-task` procedure
(`.claude/skills/finish-task/SKILL.md`, `/finish-task` in Claude Code). In short:

1. **Tests**: new/changed behavior is tested; obsolete tests removed.
2. **Docs**: update whatever the change made stale: `docs/` (architecture, development,
   security), ADRs for decisions, `DESIGN.md` for UI patterns/tokens, `README.md` for
   user-visible features, `CHANGELOG.md` (`[Unreleased]`).
3. **Agent instructions**: if you introduced a new convention, command, layer, or recurring
   workflow, or found a rule here to be wrong or outdated, update `AGENTS.md`, `CLAUDE.md`, or
   the relevant skill. Keep them short: edit and replace, don't just append.
4. **`STATE.md`**: overwrite it with the current handoff (what was done, current status,
   exact next step). It holds the present state only, never history.

If nothing needed updating, say so explicitly in your final report.

## Issues, commits, PRs

Full rules and examples: `docs/conventions.md`. Essentials:

- **Issues**: imperative title; body = Goal / Tasks / Acceptance criteria / (Out of scope) /
  `Depends on #N` / `Part of #epic`; one type label + ≥1 `area:*` label from
  `.github/labels.yml`; one PR's worth of work. Use the `create-issue` skill.
- **Commits**: Conventional Commits, `<type>(<scope>): <subject>`, imperative, ≤ 72 chars.
  Types: `feat fix perf refactor test docs build ci chore security revert`. Scopes: `dns scanners
  ai web api ui db workers auth infra security deps agents`. Body explains *why*; footer
  `Refs #N` / `Closes #N`; breaking → `!` + `BREAKING CHANGE:`. One logical change per commit.
- **PRs**: one issue per PR; title = Conventional Commit subject (PRs are squash-merged);
  branch `<issue#>-<slug>`; ≤ ~400 changed lines excl. tests/fixtures/lockfile; fill every
  section of the PR template; draft until checks pass.
- Never commit to `main` directly once branch protection is on. Never force-push shared branches.

## When unsure

Check the issue, `docs/`, and existing code patterns first. Use Context7 for current library docs
instead of relying on memory (Flask, SQLAlchemy 2.0, Celery, HTMX, pydantic APIs change).
If a requirement is ambiguous or conflicts with these rules, stop and ask rather than guessing.
