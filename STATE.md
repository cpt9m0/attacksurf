# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-11-30 · **Branch:** `213-stray-sandbox-containers` · **Issue:** #213 (Remove stray sandbox containers after a proxy restart)

## Status
Implemented #213 (durable proxy container tracking in `sandbox_proxy/state.py`, startup stray sweep + periodic hung-container killer and auto-remove reaper in `sandbox_proxy/server.py`, `SANDBOX_PROXY_STATE_PATH` config/compose volume, unit + real-container tests, and docs); running full verification gates before opening PR.

## Last task
- Squash-merged #212 (PR #222) after all 11 CI checks + `@codex review` passed.
- Added `sandbox_proxy/state.py`, startup/periodic `sweep_once()` in `sandbox_proxy/server.py`, `SANDBOX_PROXY_STATE_PATH` in `SandboxProxySettings` / `.env.example` / `compose.yaml`, and unit + real-container restart/launcher-crash tests.

## Next step
Open PR for #213 (`Closes #213`), confirm CI checks + `@codex review` pass, squash-merge, then proceed to #214 (`Refuse a sandbox staging root that the service user doesn't own`).

## Open threads
- Epic #67 Wave 1 issues `#214`, `#88`, `#90`, `#98`, `#93`–`#96` and blocked Wave 2–4 issues remain open.
- `sandbox-images.lock` remains `{}` and `compose.prod.yaml` runs no sandbox services until #215.

## Notes for the next agent
- Use `SCALE_BUDGET_SECONDS=180` for the full test suite on this 2-core dev machine.
