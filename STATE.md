# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-17 · **Branch:** `106-android-sdk-inventory` · **Issue:** #106 / PR #256

## Status

Done: Codex review comments on PR #256 (`binary.android.sdks`, `#106`) are addressed and verified
on branch `106-android-sdk-inventory`.

## Last task

- Tightened `sandbox_tools/android_sdks.py` so oversized entries, DEX `type_ids` / file counts,
  protobuf field/depth caps, or cumulative read-budget exhaustion reject with `input_too_large`
  instead of silently skipping entries.
- Updated `_record_maven_lib` and `_collect_maven_queries` (plus `android_sdks_output.py`) to
  reject `MAX_PACKAGES` / `MAX_VERSIONS_PER_SDK` overflows with `too_many_packages`.
- Preserved exact Maven `groupId:artifactId` case across SDK grouping, POM query generation, and
  `android_sdks_output.py` vulnerability/evidence matching, added unit tests, updated ADR 0045
  and `docs/scanners.md`, and refreshed `sandbox-images.lock`.

## Next step

Wait for CI and re-review on PR #256, merge once green, then implement `#107` (iOS IPA analysis:
`Info.plist`, entitlements, `embedded.mobileprovision`, `ats_disabled` / `ats_exceptions` /
`get_task_allow` / `encrypted_binary`, deep links, and framework analysis).

## Open threads

- PR #256 Codex review threads addressed in the follow-up commit; awaiting CI / merge.

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit, and note the two
  `gcc -Wl,--disable-new-dtags` tests in `tests/integration/sandbox/test_binary_native.py` target GNU
  `ld` on Linux.
- Use `SCALE_BUDGET_SECONDS=300` and a disposable `*_test` PostgreSQL database for the full test
  suite on local macOS.
