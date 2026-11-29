# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-11-28 · **Branch:** `84-sandbox-ci` · **Issue:** #84 (Analysis sandbox runner and analysis worker)

## Status
PR #207 (`Closes #84`) is marked ready for review, but the author review isn't confirmed. `main` (`89416fb`) is merged into the branch, with conflicts in `CHANGELOG.md` and `STATE.md` resolved. CI last passed at `80a2304`, before this merge.

## Last task
- Merged `main`: #203 and #208 to #210 (#79 to #82), which complete web epic #66.
- On the merged code: Ruff, Pyright, import-linter and the full suite passed (4086 passed, 92 skipped, coverage 94.43%, `SCALE_BUDGET_SECONDS=180`). The skips include the sandbox runtime, browser and live LLM tests.
- Updated PR #207's description before the merge. Its merge item is still unticked.

## Next step
In order (skip any already done; commit, push and merge only when the author asks):
1. Commit the merge.
2. Push with `SCALE_BUDGET_SECONDS=180 git push` and wait for all PR #207 checks, including `sandbox (runsc)` and `web-e2e`. If no checks start, look for merge conflicts (`gh pr view 207 --json mergeable`); merge `main` in, don't force-push.
3. Update PR #207's description: tick the merge item and replace the old CI and test results.
4. Author review: the `.env.example` diff and the `/tmp` change (ADR 0034), then the AI-assistance checkbox. The 4 added `.env.example` lines, pasted by the author, were compared with the code and no problem was found; the author hasn't confirmed either checkbox. `docs/conventions.md` wants a PR kept as draft until its checklist is done.
5. Squash-merge. Check the final message: title as the subject, with `Closes #84`.
6. After the merge, confirm #84 closed and CI on `main` passed. Then start #92 once its dependencies are checked.

To edit the PR description, `gh pr edit` fails here (Projects classic error); use `gh api -X PATCH repos/cpt9m0/attacksurf/pulls/207 -F body=@<file>`.

## Open threads
- Output over 2 MiB: tests show the run is killed and flagged, not that an analysis job fails (no analysis task exists yet).
- PR #207 is over the ~400-line guideline (noted in its description).
- Compose guard gap: the all-services socket check misses a `/run` or `/var/run` mount.
- **Proxy trust:** the proxy has no caller authentication and `worker-analysis` shares its network (`docs/security.md`; #92 must close it before prod).
- **Dropped dev jobs:** no `analysis.*` task is registered, so `worker-analysis` drops those messages and job rows stay `queued`. #87 and #101 are closed; comments and docs saying they will register tasks are stale (`compose.yaml`, `docs/architecture.md`, `docs/security.md`).
- Also stale: `docs/architecture.md` says no analyzer image exists (the test fixture does); the `pre-pr-check` skill's CI job list lacks `sandbox (runsc)`.
- **#92** now also holds prod compose, `runsc` on the VPS, the proxy bypass and prod isolation tests. It must also remove or change the profile guard test in `tests/unit/scanners/test_profiles.py`.
- Follow-up issues to file before #92: stray `attacksurf-*` container cleanup after a proxy restart; `/tmp/attacksurf-sandbox` symlink hardening.
- First analysis scanner calling `SandboxRunner.run` must `get_scoped` the artifact first, with a tenant-isolation test.
- From AI summary (#26): prioritize assets in the 200-asset summary input, live eval results, and Claude list prices in `ai/pricing.py`.

## Notes for the next agent
- The sandbox work continues with #92 after #84 (check its other dependencies first).
- The 1k scale test exceeds 90 s on the two-core dev machine: use `SCALE_BUDGET_SECONDS` (`docs/development.md`).
- DB tests need `TEST_DATABASE_URL`; `.github/scripts/pytest-hook.sh` resolves it.
