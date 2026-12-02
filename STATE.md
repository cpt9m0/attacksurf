# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-01 · **Branch:** `98-adr-code-llm` · **Epic:** #67 (codebase module)

## Status
Working through the Epic 67 execution plan (`docs/plans/67-epic/67-epic-execution-plan.md`, posted
on issue #67) in phase order: #214, #98, #93, #94, #95, #96, #217, then #88 / #215 and the rest.

- **#214** (safe sandbox staging root): implemented and PR **#224** open (`Closes #214`).
- **#98** (ADR 0037, code/binary content to LLMs): this branch — ADR written, `docs/security.md`
  and `docs/architecture.md` updated; PR next.

## Last task
- Squash-merged #213 (PR #223).

## Next step
Open the #98 PR (`Closes #98`), run the codex review loop, squash-merge, then start #217
(`.gitleaksignore`) and #96 (`RelationKind.REFERENCES` + migration).

## Open threads
- Epic #67: #88–#100 and #214–#217 open; #97 (UI) is handled by a sibling worker.
- `sandbox-images.lock` stays `{}` and `compose.prod.yaml` runs no sandbox services until #215.
- A sibling agent works in `/home/ubuntu/data/workspace/attacksurf`; this lane works in the
  `attacksurf-nonui` git worktree to avoid collisions.

## Notes for the next agent
- `gh issue view` fails on this repo (Projects classic GraphQL deprecation); use
  `gh api repos/cpt9m0/attacksurf/issues/<n>`.
- DB tests: `TEST_DATABASE_URL=postgresql+psycopg://attacksurf:test@127.0.0.1:5433/attacksurf_test`
  (container `attacksurf-test-db`).
