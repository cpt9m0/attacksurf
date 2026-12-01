# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-01 · **Branch:** `214-safe-staging-root` · **Epic:** #67 (codebase module)

## Status
Working through the Epic 67 execution plan (`docs/plans/67-epic/67-epic-execution-plan.md`, also
posted on issue #67) in phase order: #214, #98, #93, #94, #95, #96, #217, then #88 / #215, then the
rest.

In progress: **#214** (refuse an unsafe sandbox staging root). Added
`attacksurf/sandbox_staging.py` (`ensure_staging_root`), wired into the worker, launcher and proxy
start-up, moved the dev default to `/var/lib/attacksurf/artifacts`, mounted the root read-only into
the proxy, and updated tests, docs and the CHANGELOG. Local gates pass; PR next.

## Last task
- Squash-merged #213 (PR #223): durable proxy container tracking, startup stray sweep, periodic
  hung-container killer (`sandbox_proxy/state.py`, `sandbox_proxy/server.py`).

## Next step
Open the #214 PR (`Closes #214`), run the codex review loop, squash-merge. Then #98 (ADR 0037,
docs only), then the #93/#94/#95 scanners.

## Open threads
- Epic #67: #88–#100 and #214–#217 open; #97 is the only UI-touching issue.
- `sandbox-images.lock` stays `{}` and `compose.prod.yaml` runs no sandbox services until #215.

## Notes for the next agent
- `gh issue view` fails on this repo (Projects classic GraphQL deprecation); use
  `gh api repos/cpt9m0/attacksurf/issues/<n>`.
- Full suite: `uv run pytest` (~4 min; DB tests need `TEST_DATABASE_URL`). The plan file has a
  PostgreSQL-from-tarball recipe for sandboxes without Docker.
