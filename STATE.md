# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-14 · **Branch:** `103-binary-secrets-endpoints` · **Issue:** #103

## Status

Embedded secrets and endpoint extraction for binaries (#103, ADR 0043) is implemented on
`103-binary-secrets-endpoints` with draft PR #253 open. The `binary.secrets` scanner runs inside
the `gitleaks` sandbox image via `AnalyzerSpec.image_key="gitleaks"`, extracts bounded
ASCII/UTF-16LE strings per section (ELF, PE, Mach-O thin/fat), APK (`classes*.dex`,
`res/values*/strings.xml`, `resources.arsc`), and IPA (`Payload/*.app/**/*.plist` and `*.json`),
redacts secrets with ADR 0035 previews and per-org HMAC-SHA256 keying (`binary.secrets.*`),
links verified-root endpoints into the asset graph (`RelationKind.REFERENCES`), and emits
`binary.references.internal_host` and `binary.network.cleartext_endpoint` findings.

## Last task

- Added shared gitleaks rule mapping (`scanners/secrets_rules.py`), updated
  `scanners/code/secrets_output.py`, and added 12 new rules (`binary.secrets.*`,
  `binary.references.internal_host`, `binary.network.cleartext_endpoint`) in
  `domain/rules/binary.py`.
- Implemented stdlib-only `sandbox_tools/binary_strings.py`, `extract_binary_references` in
  `sandbox_tools/references.py`, and `sandbox_tools/binary_secrets.py`.
- Added `AnalyzerSpec.image_key` in `sandbox_launcher/catalog.py` and registered `binary-secrets`
  (`image_key="gitleaks"`).
- Added `scanners/binary/secrets_output.py` and `scanners/binary/secrets.py`, registered
  `binary.secrets` in `app.py` and `workers/app.py`, and updated `BINARY_STATIC_PROFILE`
  (`scanners/profiles.py`) and `BINARY_SCANNERS` (`services/binaries.py`).
- Wrote unit, Postgres integration, and real-container sandbox tests (`test_binary_strings.py`,
  `test_binary_secrets.py`, `test_references.py`, `test_secrets.py`,
  `test_binary_secrets_integration.py`, `tests/integration/sandbox/test_binary_secrets.py`),
  updated existing binary/catalog/profile tests, and wrote ADR 0043, `docs/scanners.md`, and
  `CHANGELOG.md`.
- Opened PR #253 and refreshed `sandbox-images.lock` with the multi-arch digests from CI's
  `analyzer-lock` run on commit `1641806`.
- Addressed Codex review comments on PR #253: fixed standalone host/port regex parsing in
  `sandbox_tools/references.py`, bounded decoded string-pool and DEX allocations during decoding
  and caught `ExpatError` for malformed IPA plists in `sandbox_tools/binary_strings.py`, with
  regression tests.

## Next step

Wait for CI (including `analyzer-lock`) on PR #253, refresh `sandbox-images.lock` from CI's
`analyzer-lock` output for the `sandbox_tools/` fixes, mark PR #253 ready for review, and merge;
next epic #68 issue is #105 (Android APK analysis) / #107 (iOS IPA analysis).

## Notes for the next agent

- `sandbox-images.lock` has been refreshed with the `moby/buildkit:v0.35.0` digests from CI's
  `analyzer-lock` run on commit `1641806`.
- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit.
- Use `SCALE_BUDGET_SECONDS=180` and a disposable `*_test` PostgreSQL database for the full test
  suite.
