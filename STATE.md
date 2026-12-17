# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-16 · **Branch:** `106-android-sdk-inventory` · **Issue:** #106 (Android SDK inventory + vulnerable libraries)

## Status

Done: Android APK SDK/tracker inventory and offline OSV Maven matching (`#106`, ADR 0045) are
implemented and verified on branch `106-android-sdk-inventory`.

## Last task

- Added stdlib-only `sandbox_tools/android_sdks.py` (parsing `META-INF/*.version`, Gradle
  `dependencies.pb`, Play/Firebase `.properties`, Maven `pom.properties`, and `classes*.dex`
  `type_ids` prefixes, running `osv-scanner --offline` against `/data/osv`).
- Registered `binary-android-sdks` (`image_key="osv-scanner"`) in `sandbox_launcher/catalog.py`
  and updated `sandbox_launcher/container.py` so `osv-scanner`-backed specs receive `/data/osv:ro`
  without modifying `sandbox_proxy/policy.py`.
- Added shared `scanners/osv_matching.py`, `binary.android.sdks` scanner, `binary.android.vulnerable_library`
  rule, `Asset.details["android_sdks"]` inventory, `apk_sdks.apk` + OSV Maven `GHSA-3cqm-mf7h-prrj`
  fixtures, unit/DB/container tests, ADR 0045, and refreshed `sandbox-images.lock`.

## Next step

Open PR for `#106`, then implement `#107` (iOS IPA analysis: `Info.plist`, entitlements,
`embedded.mobileprovision`, `ats_disabled` / `ats_exceptions` / `get_task_allow` /
`encrypted_binary`, deep links, and framework analysis).

## Open threads

none

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit, and note the two
  `gcc -Wl,--disable-new-dtags` tests in `tests/integration/sandbox/test_binary_native.py` target GNU
  `ld` on Linux.
- Use `SCALE_BUDGET_SECONDS=300` and a disposable `*_test` PostgreSQL database for the full test
  suite on local macOS.
