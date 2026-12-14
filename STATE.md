# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-14 · **Branch:** `103-binary-secrets-endpoints` · **Issue:** #103

## Status

Embedded secrets and endpoint extraction for binaries (#103, ADR 0043) is implemented on
`103-binary-secrets-endpoints` (cut from updated `main` at PR #252). The `binary.secrets` scanner
runs inside the `gitleaks` sandbox image via `AnalyzerSpec.image_key="gitleaks"`, extracts bounded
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

## Next step

Open a PR for `103-binary-secrets-endpoints`, refresh `sandbox-images.lock` with the updated
`sandbox_tools/` digests from CI's `analyzer-lock` job (local Docker Desktop uses BuildKit v0.26.2
rather than CI's pinned `moby/buildkit:v0.35.0`), wait for CI checks (including `sandbox (runsc)`),
and merge; next epic #68 issue is #104 (done) -> #105 (Android APK analysis) / #107 (iOS IPA
analysis).

## Notes for the next agent

- `sandbox-images.lock` was intentionally left at `main`'s digests because local `docker buildx`
  runs BuildKit v0.26.2 instead of CI's pinned `moby/buildkit:v0.35.0`. Grab the candidate lock
  from CI's `analyzer-lock` diff once pushed.
- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit.
- Use `SCALE_BUDGET_SECONDS=180` and a disposable `*_test` PostgreSQL database for the full test
  suite.
