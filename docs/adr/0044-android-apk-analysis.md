# 0044. Static Android APK analysis and per-ABI native library inspection

- Status: accepted; amends [0018](0018-analysis-tool-images.md) and [0036](0036-binary-static-analysis.md)
- Date: 2026-12-14

## Context
Uploaded mobile packages (`.apk`) share `/assets/upload-binary` and `BINARY_STATIC_PROFILE` (#101,
#102, #103, ADRs 0036 and 0043). Implementing Android manifest, signing, Network Security Config,
deep-link, and per-ABI native library (`lib/*/*.so`) analysis (#105) requires four architectural
decisions:

1. Whether `lib/*/*.so` inspection should bundle LIEF inside the Android analyzer image or run inside
   the existing `binary-native` image.
2. How `androguard` is packaged in `binary-android` without violating Python 3.15 wheel pinning,
   AGPL-3.0-or-later license compatibility, or ADR 0018's two-week supply-chain rule.
3. Which binary uploads queue `binary.android`, and how non-APK formats are handled cleanly.
4. How `static_references` from `binary.secrets` (#103) and `binary.android` (#105) combine within a
   single scan without overwriting each other's informational reference list.

## Decision

### 1. One tool per image: `binary-android` (androguard) + `binary-native` (LIEF for `lib/*/*.so`)
- `sandbox/images/binary-android` installs `androguard==4.1.4` and its minimal APK/AXML runtime
  dependencies (`apkInspector==1.3.7`, `asn1crypto==1.5.1`, `cffi==2.1.1`, `colorama==0.4.6`,
  `cryptography==50.0.2`, `loguru==0.8.0`, `lxml==6.2.0`, `pycparser==3.12`) on the pinned
  `python:3.15-slim` base as `USER 65532:65532` with `--no-deps --require-hashes --only-binary=:all:`.
  Optional CLI/graphing extras (`ipython`, `matplotlib`, `networkx`, `mutf8`) are excluded so
  only verified AGPL-compatible, two-week-eligible wheels enter the image.
- `lib/<abi>/*.so` analysis runs inside `binary-native` (`sandbox/images/binary-native/analyze.py`,
  amending ADR 0036). When `format == "apk"`, `binary-native` safely streams up to 64 `lib/<abi>/*.so`
  ELF libraries into `/scratch` (rejecting symlinks, encrypted entries, and >100:1 ratio bombs),
  evaluates ELF hardening and #104 component signatures per library, and reports `location =
  "lib/<abi>/<name>.so"` with `abi` and `path` metadata.

### 2. ZIP-hint queueing and non-APK pass-through
- `services.binaries.upload_binary` queues `("binary.native", "binary.secrets", "binary.android")`
  when the upload's leading bytes match `zip` (`hint == "zip"`), and `("binary.native",
  "binary.secrets")` for native ELF/PE/Mach-O uploads.
- `binary-android/analyze.py` classifies non-APK formats (`elf`, `pe`, `macho`, `macho_fat`, `ipa`)
  as `{"version": 1, "status": "ok", "format": fmt, "android": null}` so `.ipa` uploads sharing the
  ZIP hint succeed cleanly until #107 adds iOS IPA analysis.

### 3. Manifest, NSC, signing rules, and deep-link graph linking
- `binary.android` evaluates nine catalog rules:
  - `binary.android.debuggable` (`HIGH`)
  - `binary.android.debug_certificate` (`HIGH`)
  - `binary.android.exported_component` (`MEDIUM`, overridden to `HIGH` for `provider`; launcher
    activities, disabled components, and permission-protected components are excluded)
  - `binary.android.cleartext_traffic` (`MEDIUM`; checks NSC `<base-config>`, inherited
    `<domain-config>` excluding loopback, manifest `usesCleartextTraffic`, and `targetSdk < 28`)
  - `binary.android.user_cas_trusted` (`MEDIUM`; `<debug-overrides>` triggers only when
    `debuggable="true"`)
  - `binary.android.v1_signature_only` (`MEDIUM`; v1 present without v2/v3/v3.1)
  - `binary.android.allow_backup` (`LOW`; explicit `true` or omitted without `dataExtractionRules`)
  - `binary.android.old_min_sdk` (`LOW`; `minSdkVersion < 24`)
  - `binary.android.dangerous_permissions` (`INFO`; aggregated runtime dangerous permissions)
- Manifest `<intent-filter>` `<data android:host>` entries (with leading `*.` stripped and
  XML/single-label custom verbs filtered) emit `StaticReference` candidates with `in_config=True` so
  verified org roots create `SUBDOMAIN`/`URL` assets and `RelationKind.REFERENCES` edges (#96).

### 4. Same-scan `static_references` merging
- `services.scan_results.persist_scan_output` tracks `scan.stats["static_references_written"]` per
  scan so when multiple scanners on the same `Scan` (e.g. `binary.secrets` and `binary.android`)
  emit `static_references`, their `Asset.details["static_references"]["info_only"]` lists merge and
  deduplicate cleanly while a subsequent scan still starts fresh.

## Consequences
- `sandbox-images.lock` includes `binary-android` and refreshed `binary-native` digests, and CI's
  `sandbox` and `analyzer-lock` jobs build and verify `binary-android` alongside the existing
  analyzers.
- Future #106 (Android SDK inventory) and #107 (iOS IPA analysis) can reuse `binary-android` /
  `binary-native` and the same-scan `static_references` merge without modifying the upload flow.
