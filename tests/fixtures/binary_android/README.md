# Android APK Test Fixtures (#105)

Minimal synthetic `.apk` packages used to verify `binary-android` (`androguard`), `binary.android`,
and `binary-native` (`lib/*/*.so` per ABI). Signing keys are generated ephemerally at build time and
never committed.

Regenerate with:

```bash
uv run python tests/fixtures/binary_android/build_apks.py
```

- `apk_vulnerable.apk`: triggers all 9 `binary.android.*` rules (v1-only debug cert, `minSdk=21`,
  `debuggable=true`, `allowBackup=true`, cleartext + user CAs in binary AXML NSC resolved via
  `resources.arsc`, exported unprotected service + provider, deep-link hosts, and dangerous
  permissions) plus `lib/arm64-v8a/libunhardened.so` and `lib/x86_64/libhardened.so`.
- `apk_hardened.apk`: v2-signed release cert, `minSdk=26`, `targetSdk=34`, `debuggable=false`,
  `allowBackup=false`, NSC denying cleartext + trusting only system CAs (`<debug-overrides>` kept
  inactive because `debuggable=false`), and `lib/arm64-v8a/libhardened.so` (0 findings).
- `apk_domain_nsc.apk`: v1+v2 release-signed with `@xml/nsc_domains` enabling domain-level
  cleartext and user CA trust for `legacy.acme.example`.
- `apk_sdks.apk`: v2 release-signed APK (#106) with `META-INF/com.squareup.okhttp3_okhttp.version`
  (`4.9.1`, triggers `binary.android.vulnerable_library` for `CVE-2021-0341`),
  `META-INF/androidx.core_core.version`, `app-metadata.properties`, `dependencies.pb`,
  `play-services-ads.properties`, and a minimal `classes.dex` containing OkHttp, Retrofit,
  Firebase Analytics, Google Mobile Ads, and AppsFlyer descriptors.
