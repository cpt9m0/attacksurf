# 0045. Android SDK inventory and offline OSV Maven matching

- Status: accepted; amends [0018](0018-analysis-tool-images.md),
  [0036](0036-binary-static-analysis.md), and [0044](0044-android-apk-analysis.md)
- Date: 2026-12-16

## Context
Uploaded Android packages (`.apk`) already run `binary.native`, `binary.secrets`, and
`binary.android` (`androguard`) under `BINARY_STATIC_PROFILE` (#105, ADR 0044). Inventorying
third-party SDKs and privacy trackers and flagging known-vulnerable Maven libraries (#106)
requires three architectural decisions:

1. Which sandbox container image should inspect APK SDK metadata and match Maven libraries against
   the offline OSV snapshot volume (`attacksurf_osv:/data/osv:ro`, #93, ADR 0018).
2. How `Asset.details` should store the SDK and tracker inventory without displacing `binary.android`
   manifest, signing, and Network Security Config fields inside the 16 KiB observation cap.
3. How non-APK ZIP uploads (`.ipa`) sharing `format_hint == "zip"` should behave until #107 ships.

## Decision

### 1. Dedicated `binary.android.sdks` scanner reusing `image_key="osv-scanner"`
- `sandbox_launcher/catalog.py` registers `binary-android-sdks` with `image_key="osv-scanner"`,
  `wall_time_seconds=180`, and command
  `("/usr/local/bin/python", "-I", "-m", "attacksurf.sandbox_tools.android_sdks", "/input/artifact")`.
- `sandbox_launcher/container.py` mounts `attacksurf_osv:/data/osv:ro` whenever
  `(analyzer.spec.image_key or analyzer.spec.name) == "osv-scanner"`. `sandbox_proxy/policy.py`
  remains unchanged: `OSV_BIND` stays restricted solely to the `osv-scanner` image digest.
- `sandbox_tools/android_sdks.py` stays standard-library-only (ADR 0017), parses bounded ZIP
  entries without executing or decrypting the APK:
  - `META-INF/*.version` files (with curated stem aliases for non-dotted stems such as `okhttp` and
    AGP `<groupId>_<artifactId>.version` parsing),
  - Gradle `AppDependencies` protobuf (`BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb`,
    `META-INF/**/dependencies.pb`), Google Play Services / Firebase AAR client `.properties`,
    Maven `META-INF/maven/<groupId>/<artifactId>/pom.properties`, and AGP/Kotlin build metadata
    (`app-metadata.properties`, `kotlin-tooling-metadata.json`),
  - `classes*.dex` `type_ids` descriptors matched against a curated catalog of ~40 Android SDKs
    and privacy trackers (`ads`, `analytics`, `attribution`, `crash_reporting`, `push`).
- Versioned Maven `(groupId, artifactId, version)` coordinates preserve exact case as inventory and
  OSV query identity (case-insensitive matching is used only for human-readable catalog display
  metadata), are written to a synthetic `/scratch/osv/pom.xml`, and are scanned offline via
  `osv-scanner --offline --x-plugins java/pomxml` against `/data/osv/current` (failing closed when
  missing or older than 7 days per ADR 0018).
- Incomplete APK inspection or dependency-query overflow fails closed via `EXIT_REJECTED`
  (`input_too_large` when an entry, DEX `type_ids`/protobuf table, DEX file count, or cumulative
  read budget exceeds bounds; `too_many_packages` when Maven coordinates exceed `MAX_PACKAGES` or
  `MAX_VERSIONS_PER_SDK`) so partial inventories cannot complete or auto-fix prior findings.
- Non-APK formats (`elf`, `pe`, `macho`, `macho_fat`, `ipa`) exit `0` with `"android_sdks": null`
  before touching `/data/osv`.

### 2. Rule `binary.android.vulnerable_library` and `Asset.details["android_sdks"]`
- `binary.android.sdks` (`scanners/binary/android_sdks.py`) shares OSV advisory enrichment and
  CVSS/KEV/EPSS scoring helpers (`scanners/osv_matching.py`) with `code.deps`, emitting one
  `binary.android.vulnerable_library` finding per vulnerable `(Maven, <groupId>:<artifactId>,
  <version>)` with `Confidence.HIGH` and stable `vuln_set_sha256` digests so suppression survives
  snapshot date and EPSS refreshes.
- `Asset.details["android_sdks"]` stores a separate, progressively trimmed 16 KiB observation
  containing `osv_snapshot`, `build_metadata`, `summary` (`total_sdks`, `versioned_sdks`,
  `vulnerable_sdks`, `tracker_count`, `tracker_categories`), `trackers`, and `sdks` for the
  Binaries UI (#108) and AI triage/summary workflows (#109, #110).
- `BINARY_STATIC_PROFILE` and `services.binaries.MOBILE_BINARY_SCANNERS` include
  `binary.android.sdks`.

## Consequences
- `sandbox-proxy` policy stays minimal and unchanged while `binary.android.sdks` gets the exact
  pinned `osv-scanner` binary and `/data/osv:ro` snapshot without adding another container image.
- `Asset.details["android"]` and `Asset.details["android_sdks"]` maintain independent 16 KiB
  budgets and independent `Finding.scanner` diff scopes (ADR 0027).
- `sandbox-images.lock` requires refreshed digests whenever `src/attacksurf/sandbox_tools/`
  changes.
