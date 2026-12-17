# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-17 · **Branch:** `259-deploy-target-script` · **Issue:** #259 (deploy with the
target commit's script)

## Status

In review: the fix for #259 is up as a PR, waiting for CI and the user to merge.

## Last task

- `scripts/deploy.sh` hands over to the target commit's copy of itself before any checkout, so a
  rollback can no longer leave an old script deploying a newer `compose.prod.yaml`.
- Added `tests/unit/test_deploy_script.py` (real git repositories, stubbed Docker), and updated
  `docs/deployment.md` and `CHANGELOG.md`.

## Next step

Merge the PR once green. The separate PR #258 (`beat` memory limit, #257) is also open.

## Open threads

- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- The first deploy that ships #259 is still performed by the old script on the host.
- #106 / PR #256 is merged; the next roadmap item is #107 (iOS IPA analysis).
