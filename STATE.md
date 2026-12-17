# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-14 · **Branch:** `105-android-apk-analysis` · **Issue:** #105

## Status

Android APK static analysis (#105, ADR 0044) is implemented on `105-android-apk-analysis` (branched
from updated `main` at `df31e80`):
- New networkless `binary-android` sandbox image (`androguard==4.1.4` + minimal hash-pinned
  runtime wheels) and `binary.android` scanner emitting nine `binary.android.*` rules
  (`debuggable`, `allow_backup`, `cleartext_traffic`, `user_cas_trusted`, `exported_component` with
  `HIGH` severity for `provider`, `old_min_sdk`, `v1_signature_only`, `debug_certificate`,
  `dangerous_permissions`), `Asset.details["android"]`, and deep-link `StaticReference` graph links.
- Extended `binary-native` (`binary.native`) to extract and analyze APK `lib/<abi>/*.so` ELF
  libraries per ABI (`location = "lib/<abi>/<name>.so"`).
- Wired `MOBILE_BINARY_SCANNERS` on `hint == "zip"` uploads, same-scan `static_references` merging in
  `services/scan_results.py`, CI / `build-production-analyzers.sh`, multi-arch `sandbox-images.lock`,
  and committed minimal fixture APKs (`tests/fixtures/binary_android/`).

## Last task

- Implemented issue #105 across `sandbox/images/binary-android/`, `sandbox/images/binary-native/`,
  `src/attacksurf/`, `tests/`, `docs/adr/0044-android-apk-analysis.md`, `docs/scanners.md`,
  `CHANGELOG.md`, `NOTICE`, CI scripts, and `sandbox-images.lock` (multi-arch digests built with
  `moby/buildkit:v0.35.0`).

## Next step

Commit, push `105-android-apk-analysis`, open a PR closing #105, and confirm CI checks (including
`sandbox (runsc)` and `analyzer-lock`) pass green. Next epic #68 issues are #106 (Android SDK
inventory + vulnerable libraries) and #107 (iOS IPA analysis).

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit, and note the two
  `gcc -Wl,--disable-new-dtags` tests in `tests/integration/sandbox/test_binary_native.py` target GNU
  `ld` on Linux.
- Use `SCALE_BUDGET_SECONDS=180` and a disposable `*_test` PostgreSQL database for the full test
  suite.
