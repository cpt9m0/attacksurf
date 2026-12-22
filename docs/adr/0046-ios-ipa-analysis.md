# 0046. Static iOS IPA analysis and framework component inspection

- Status: accepted; amends [0018](0018-analysis-tool-images.md),
  [0036](0036-binary-static-analysis.md), and [0044](0044-android-apk-analysis.md)
- Date: 2026-12-20

## Context
Uploaded iOS packages (`.ipa`) share `/assets/upload-binary` and `BINARY_STATIC_PROFILE` (#101,
#102, #103, #105, #106). Covering high-signal iOS static checks (#107) requires four design
decisions:

1. Which sandbox container image should parse `Info.plist`, Mach-O `LC_CODE_SIGNATURE`
   entitlements, FairPlay encryption headers (`LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64`), and
   `embedded.mobileprovision`.
2. How `binary.native` (#102) should handle Mach-O executables and frameworks inside an `.ipa`
   without duplicating macOS-only or iOS-specific rules.
3. How custom URL schemes and Associated Domains map into findings and asset-graph links (#96).
4. How `embedded.mobileprovision` is unwrapped inside the sandbox without adding new runtime
   dependencies or invoking OpenSSL CLI tools.

## Decision

### 1. Dedicated `binary-ios` analyzer reusing `image_key="binary-native"`
- `sandbox_launcher/catalog.py` registers `binary-ios` with `image_key="binary-native"`,
  `wall_time_seconds=120`, and command
  `("/usr/local/bin/python", "/opt/binary-native/analyze_ios.py", "/input/artifact")`.
- Because `binary-native` already ships hash-pinned `lief==1.0.0` (Apache-2.0) and Python stdlib
  `plistlib` on the digest-pinned `python:3.15-slim` base, no new container image or dependency is
  needed. Only the `"binary-native"` multi-arch digest in `sandbox-images.lock` refreshes.
- `ScopeGuard` keeps `binary.native` (`{"binary-native"}`) and `binary.ios` (`{"binary-ios"}`)
  strictly separated with independent 16 KiB `Asset.details` budgets (`binary` + `components` vs
  `ios`) and independent `Finding.scanner` diff scopes (ADR 0027).
- Non-IPA uploads (`elf`, `pe`, `macho`, `macho_fat`, `apk`) exit `0` with `"ios": null`.

### 2. Bounded stdlib + LIEF parsing (`ipa_common.py`, `analyze_ios.py`)
- Shared helpers enforce `O_NOFOLLOW | O_NONBLOCK`, 512 MiB input cap, ZIP central-directory
  bounds, symlink/encrypted-entry/traversal rejection, 100:1 compression ratio bombs, single
  top-level `Payload/<App>.app/` bundle validation, XML `<!ENTITY` rejection in `plistlib`
  (while permitting Apple's `<!DOCTYPE plist ...>` and `bplist00`), and depth/node limits.
- `embedded.mobileprovision` is unwrapped by a pure-stdlib bounded ASN.1 DER/BER CMS `SignedData`
  parser supporting both definite-length DER and Apple's indefinite-length BER / chunked
  `OCTET STRING` encoding, extracting profile metadata, `profile_type`,
  `provisioned_devices_count` (never raw UDIDs), `Entitlements`, and X.509 developer certificate
  SHA-256 digests and validity metadata.
- FairPlay-encrypted slices (`cryptid != 0`) are reported as `binary.ios.encrypted_binary`
  (`INFO`) noting limited static analysis; apps are never decrypted (epic #68 boundary).
- Mach-O `LC_CODE_SIGNATURE` SuperBlobs check both XML/bplist entitlements (`0xFADE7171`) and
  ASN.1 DER `[APPLICATION 16]` entitlements (`0xFADE7172`, CoreEntitlements `[CONTEXT-SPECIFIC 16]`
  `0xB0` dictionary container or `SET` `0x31`) as a fallback.

### 3. Rules, Associated Domains, and IPA Mach-O / framework analysis
- Five `binary.ios.*` rules:
  - `binary.ios.ats_disabled` (`MEDIUM`): `NSAppTransportSecurity.NSAllowsArbitraryLoads = true`
    when not overridden on iOS 10+ by the presence of `NSAllowsLocalNetworking`,
    `NSAllowsArbitraryLoadsInWebContent`, or `NSAllowsArbitraryLoadsForMedia` (still flagged with
    `applies_to_pre_ios10_only` if `MinimumOSVersion` is `< 10`).
  - `binary.ios.ats_exceptions` (`LOW`): `NSAllowsArbitraryLoadsInWebContent`,
    `NSAllowsArbitraryLoadsForMedia`, or non-loopback `NSExceptionDomains` weakening ATS (insecure
    HTTP, TLS `< TLSv1.2`, or forward secrecy disabled).
  - `binary.ios.get_task_allow` (`HIGH`): `get-task-allow` enabled in Mach-O entitlements or
    `embedded.mobileprovision` (an explicit `false` in Mach-O overrides the profile).
  - `binary.ios.encrypted_binary` (`INFO`): FairPlay `cryptid != 0` on any Mach-O slice.
  - `binary.ios.url_schemes` (`INFO`): custom non-`http(s)` `CFBundleURLSchemes`.
- `com.apple.developer.associated-domains` entries emit `StaticReference(scheme="https",
  in_config=True)` candidates (stripping `*.` and excluding RFC 2606 example domains and `.invalid`)
  so verified org roots gain `SUBDOMAIN`/`URL` assets and `RelationKind.REFERENCES` edges (#96),
  merging cleanly with `binary.secrets`.
- `binary.native` analyzes `Payload/<App>.app/<CFBundleExecutable>`,
  `Frameworks/<Name>.framework/<Exec>`, and `Frameworks/*.dylib` with LIEF:
  - Evaluates `binary.hardening.no_pie` and `binary.hardening.unsigned`, skipping macOS-only
    `binary.hardening.no_hardened_runtime` and duplicate `binary.hardening.get_task_allow` on
    `ipa` slices.
  - Feeds framework `Info.plist` versions (`source="framework_plist"`, rank `3`,
    `Confidence.MEDIUM`) into `Asset.details["components"]` and `binary.components.known_vulnerable`
    CVE matching (#104).
  - Header-only IPAs with no Mach-O binaries (e.g. upload sniff fixtures) return empty
    `slices: []` and `components: []`.

### 4. Pipeline wiring
- `BINARY_STATIC_PROFILE` and `services.binaries.MOBILE_BINARY_SCANNERS` include `"binary.ios"`.

## Consequences
- `sandbox-images.lock` requires no new image key, only the refreshed `"binary-native"` digest.
- Uploaded IPAs receive manifest/ATS/entitlements/provisioning analysis, Mach-O hardening,
  framework version CVE matching, and Associated Domains asset-graph linking alongside
  `binary.secrets`.
