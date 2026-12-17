# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-16 · **Branch:** `dependabot/docker/docker-images-25c4702e9f` · **Issue:** PR #255 (docker-images base bump)

## Status

PR #254 (#105 Android APK analysis) is merged on `main`. PR #255 is updated with `main`,
`sandbox/images/binary-android/Dockerfile` aligned to `python:3.15-slim@sha256:b70a7fb`, and
`sandbox-images.lock` regenerated and verified for all 7 production analyzers.

## Last task

- Merged `origin/main` (`295c6ca`) into `dependabot/docker/docker-images-25c4702e9f`.
- Bumped `sandbox/images/binary-android/Dockerfile` base digest from `08a4c22` to `b70a7fb` so
  all 9 Dockerfiles share the same pinned `python:3.15-slim` digest.
- Regenerated and verified `sandbox-images.lock` across all 7 production analyzers using the
  CI-pinned `moby/buildkit:v0.35.0@sha256:aa632b921ef07411d2cb77292cd34213d4f7b384001d6fceef1e1f25bf9752bb`
  builder.
- Verified `ruff`, `lint-imports`, `pyright`, `pre-commit`, full `pytest`, and PR #255 CI checks.

## Next step

Merge PR #255 once ready, then start the next epic #68 issue (#106 Android SDK inventory +
vulnerable libraries or #107 iOS IPA analysis).

## Open threads

none

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit, and note the two
  `gcc -Wl,--disable-new-dtags` tests in `tests/integration/sandbox/test_binary_native.py` target GNU
  `ld` on Linux.
- Use `SCALE_BUDGET_SECONDS=300` and a disposable `*_test` PostgreSQL database for the full test
  suite on local macOS.
