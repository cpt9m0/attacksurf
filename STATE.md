# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-20 · **Branch:** `107-ios-ipa-analysis` · **Issue:** #107 (Analyze iOS IPA bundles)

## Status

Done: #107 (static iOS IPA bundle analysis) is implemented and verified on branch
`107-ios-ipa-analysis`, ready to commit/PR. #259 / PR #260, #106 / PR #256, and #257 / PR #258 are
merged.

## Last task

- Added the `binary-ios` sandbox analyzer reusing `binary-native` (`image_key="binary-native"`) with
  shared bounded helpers (`ipa_common.py`) and `analyze_ios.py` parsing `Payload/*.app/Info.plist`,
  LIEF Mach-O `LC_CODE_SIGNATURE` entitlements (XML/bplist + DER fallback) and FairPlay `cryptid`,
  and pure-stdlib DER/BER CMS `embedded.mobileprovision`.
- Added 5 `binary.ios.*` rules (`ats_disabled`, `ats_exceptions`, `get_task_allow`,
  `encrypted_binary`, `url_schemes`), `binary.ios` scanner plugin, Associated Domains
  `StaticReference` linking (`#96`), and extended `binary.native` to analyze IPA main binaries and
  bundled frameworks/dylibs (skipping macOS-only `no_hardened_runtime` and duplicate
  `get_task_allow`; adding `framework_plist` version components for CVE matching).
- Wired `binary.ios` into `BINARY_STATIC_PROFILE`, `MOBILE_BINARY_SCANNERS`, `app.py`, and
  `workers/app.py`; added synthetic unsigned IPA fixtures (`tests/fixtures/binary_ios/`),
  unit/integration/sandbox tests, ADR 0046, docs/changelog updates, and refreshed the multi-arch
  `binary-native` digest in `sandbox-images.lock`.

## Next step

Commit/PR `#107` on `107-ios-ipa-analysis`, then start `#108` (Binaries UI: binary list, detail,
hardening matrix, and Android/iOS panel).

## Open threads

- The production database has no scheduled backup: `deploy/systemd/attacksurf-backup.timer` is
  not installed on the host.
- `scripts/deploy.sh`: with no running `web` container, `prev_image` is never assigned, so
  `set -u` aborts before a rollback can run. Not filed yet.
- `sudo make deploy` runs the script without the unit's `flock` lock, so it can overlap a timer run.

## Notes for the next agent

- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit, and note the two
  `gcc -Wl,--disable-new-dtags` tests in `tests/integration/sandbox/test_binary_native.py` target GNU
  `ld` on Linux.
- Use `SCALE_BUDGET_SECONDS=300` and a disposable `*_test` PostgreSQL database for the full test
  suite on local macOS.
