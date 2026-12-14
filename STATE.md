# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-14 · **Branch:** `103-binary-secrets-endpoints` · **Issue:** #103

## Status

Embedded secrets and endpoint extraction for binaries (#103, ADR 0043) is implemented on
`103-binary-secrets-endpoints` with PR #253 open. The `binary.secrets` scanner runs inside the
`gitleaks` sandbox image via `AnalyzerSpec.image_key="gitleaks"`, extracts bounded ASCII/UTF-16LE
strings per section (ELF, PE, Mach-O thin/fat), APK (`classes*.dex`, `res/values*/strings.xml`,
`resources.arsc`), and IPA (`Payload/*.app/**/*.plist` and `*.json`), redacts secrets with ADR
0035 previews and per-org HMAC-SHA256 keying (`binary.secrets.*`), links verified-root endpoints
into the asset graph (`RelationKind.REFERENCES`), and emits `binary.references.internal_host`
and `binary.network.cleartext_endpoint` findings.

## Last task

- Addressed Codex review comments on PR #253 in commit `60ce20f` (host/port regex parsing in
  `sandbox_tools/references.py`, bounded ARSC string-pool and DEX allocations during decoding plus
  `ExpatError` handling for malformed IPA plists in `sandbox_tools/binary_strings.py`, and
  regression tests).
- Refreshed `sandbox-images.lock` with the multi-arch `moby/buildkit:v0.35.0` digests from CI's
  `analyzer-lock` run (job `151334900236`) for commit `60ce20f`.

## Next step

Wait for CI checks (including `analyzer-lock`) and any Codex re-review on PR #253 to finish green,
then merge PR #253. Next epic #68 issue is #105 (Android APK analysis) / #107 (iOS IPA analysis).

## Notes for the next agent

- `sandbox-images.lock` holds the `moby/buildkit:v0.35.0` digests from CI's `analyzer-lock` run on
  commit `60ce20f` (job `151334900236`).
- On macOS, run `TMPDIR=/tmp` when executing `tests/unit/sandbox_proxy/test_server.py` so the
  temporary Unix domain socket path stays under the 104-byte `AF_UNIX` limit.
- Use `SCALE_BUDGET_SECONDS=180` and a disposable `*_test` PostgreSQL database for the full test
  suite.
