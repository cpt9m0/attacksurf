# 0036. Static hardening analysis of uploaded native binaries

- Status: accepted; amends [0016](0016-analysis-sandbox.md),
  [0031](0031-open-analysis-queue-before-analyzers.md) and
  [0035](0035-repository-secret-scanning.md)
- Date: 2026-11-29

## Context
Uploaded binaries (#101) store an encrypted artifact and queue the workflow
`analysis.binary_static → passive.diff → passive.finalize`, with `passive.fail_scan` as its error
callback, in the dev-only `sandbox` Compose profile (#102). Implementing native binary parsing and
exploit-mitigation checks in a sandboxed analyzer changes three prior boundaries:

1. [ADR 0035](0035-repository-secret-scanning.md) allowed `repo` assets through `ScopeGuard.check`
   only for networkless `analysis` scanners while keeping `binary` assets refused.
2. [ADR 0016](0016-analysis-sandbox.md) reserved worker/analyzer separation for future binary
   parsers such as LIEF (`binary-native`), and
   [ADR 0031](0031-open-analysis-queue-before-analyzers.md) left `analysis.binary_static`
   unregistered until the first binary analyzer shipped.
3. Unlike codebase archives, uploaded mobile packages (`.apk`, `.ipa`) use the same
   `/assets/upload-binary` route and `binary_static` profile (#101) before mobile-specific analyzers
   exist (#105, #106), so native analysis must tolerate them cleanly rather than failing mobile
   uploads.

## Decision

### Scope gate
- `ScopeGuard.check` admits a `binary` asset (`AssetType.BINARY`) exclusively for scanners on the
  `analysis` queue with a completely empty network grant: `http` is `NONE`, `http_hosts` is empty,
  `dns_lookups` is 0, and `authoritative_dns`, `zone_transfer`, `rdap`, and `tls` are off.
  `ScannerRegistry` enforces the same rule at registration time. Local read-only catalog lookups
  (`ctx.runtime.vuln_intel`, #74) run in-process without network access.
- Active HTTP, DNS, RDAP, TLS, or passive network scanners continue to be refused on `binary` assets.
  This amends ADR 0035's statement that `binary` assets stay refused.

### Worker role
- `worker-analysis` runs `analysis.binary_static` via `services.binary_scans.run_binary_scan`.
- Before staging, `_prepare_run` locks the `Scan` and then the `Job` (`FOR UPDATE`, ADR 0021 lock
  order) with `populate_existing`, verifies the scan is non-terminal, the job is unfinished, and the
  root asset is active, and loads `Artifact` via `get_scoped`. It requires a live row
  (`deleted_at is None`) of kind `BINARY`, with `key_envelope` present and `asset_id` equal to both
  `job.asset_id` and `scan.root_asset_id`. It marks the scan `running` and commits so no DB lock or
  transaction remains open during staging or container execution.
- It decrypts, verifies the stored digest, and stages the plaintext artifact without parsing or
  executing it (ADR 0028), invokes the launcher client via `ScopeGuard`'s sandbox runtime,
  validates the untrusted JSON contract into `ScanOutput`, and unstages in `finally`.

### Running `binary-native`
- The `sandbox/images/binary-native` image builds from the same digest-pinned `python:3.15-slim`
  base as the app, drops privileges to `USER 65532:65532`, and installs `lief==1.0.0` (Apache-2.0,
  `NOTICE`) from hash-pinned `cp312-abi3` manylinux wheels with
  `--no-cache-dir --no-deps --require-hashes --only-binary=:all:`.
- `analyze.py` validates magic bytes without following symlinks and parses ELF, PE (32/64 and
  Authenticode), and Mach-O (thin and universal/fat up to 16 slices, including `LC_CODE_SIGNATURE`
  `CS_RUNTIME` and `get-task-allow` entitlements) statically using LIEF. It also extracts
  third-party components from imported libraries, versioned SONAMEs, and bounded streaming scans of
  embedded version banners via `signatures.py` (#104).
- APK and IPA ZIP containers (identified via central-directory inspection without extracting entries)
  return `status: "ok"` with `slices: []` so the shared binary upload workflow succeeds until #105
  and #106 add dedicated mobile analyzers.

### Output contract v1 and limits
The analyzer prints one JSON document on stdout:

- Success (exit code `0`):
  `{"version": 1, "status": "ok", "format": "elf" | "pe" | "macho" | "macho_fat" | "apk" | "ipa", "slices": [...], "components": [...]}`
  (where `"components"` is optional/additive, capped at 100 entries, up to 4 versions per
  component).
- Rejection (exit code `3`):
  `{"version": 1, "status": "rejected", "reason": "<code>"}`
  (`unsupported_format`, `corrupt_binary`, `too_many_slices`, `output_too_large`, `input_too_large`)
- Internal error (exit code `4`):
  `{"version": 1, "status": "error", "reason": "<code>"}`
  (`io_error`, `parse_error`)

Key limits enforced before returning or persisting:
- Uploaded artifact cap: `ARTIFACT_MAX_BYTES` (default 100 MiB).
- Analyzer stdout cap: 1 MiB (`MAX_OUTPUT_BYTES`), also guarded by the launcher's 2 MiB stream cap.
- Universal/fat Mach-O slice cap: 16 slices (`MAX_FAT_ARCHS`).
- Dynamic library list cap: 200 entries per slice (`MAX_LIBRARIES`), plus 50 RPATH / RUNPATH /
  `unsafe_rpath` entries (`MAX_RPATH_ENTRIES`). `_is_unsafe_rpath` evaluates every raw and sanitized
  `DT_RPATH`/`DT_RUNPATH` entry **before** truncating the reported lists so an unsafe entry past
  index 50 cannot evade detection.
- `Asset.details["binary"]` and `Asset.details["components"]` observation cap: trimmed to fit the
  16 KiB observation details ceiling.
- Partial or mismatched slice/format payloads are rejected rather than persisted.

### Finding identity and rules
- Thirteen `binary.hardening.*` catalog rules (`LOW` and `INFO`):
  - ELF / shared: `no_pie`, `no_nx`, `no_relro`, `partial_relro`, `no_stack_canary`, `no_fortify`,
    `unsafe_rpath`.
  - PE: `no_dynamic_base`, `no_high_entropy_va`, `no_nx`, `no_cfg`, `unsigned`.
  - Mach-O: `no_pie`, `unsigned`, `no_hardened_runtime`, `get_task_allow`.
- Multi-architecture `macho_fat` binaries emit one finding per vulnerable slice with
  `location = "slice:{index}:{arch}"`. Single-slice ELF, PE, and thin Mach-O binaries use an empty
  location so rescans diff cleanly across builds.
- `binary.components.known_vulnerable` (#104): versioned components (`embedded_string` →
  `Confidence.MEDIUM`, full versioned `soname` → `Confidence.LOW`) are matched in the worker against
  local read-only NVD/KEV/EPSS intel (`ctx.runtime.vuln_intel`), keyed by canonical component slug
  (`location = "<component>"`).

### Task lifecycle and AI exclusion
- **A binary scan completes only if its `analysis` job completed.** `services.scans.finalize_scan`
  checks `Job.stage == "analysis"` for any non-`COMPLETED` row and fails the scan if present,
  preventing a skipped/failed sandbox run from reading as "clean".
- When `ARTIFACT_RETENTION_HOURS == 0`, successful completion deletes the stored artifact
  (`reason="analysis_complete"`); failures and positive retention leave cleanup to the purge task.
- `finalize_scan` still queues `ai.triage` so notification delivery keeps ADR 0032's single exit
  path, while `services.triage` and `services.summary` exclude `AssetType.BINARY` (and
  `AssetType.REPO`) findings and root assets from LLM prompts until #98, #109, and #110 implement
  binary/repo AI workflows.

### Time limits
| Limit | Value |
|---|---|
| `binary-native` analyzer wall time | 120 s (below `SANDBOX_WALL_TIME_SECONDS` default 600 s) |
| Kill grace | 30 s |
| `BinaryNative.timeout_seconds` | 180 s (under the 240 s scanner timeout) |
| Celery soft / hard time limit | 300 s / 330 s |

### Development only
- `worker-analysis`, `sandbox-proxy`, and `sandbox-launcher` remain restricted to the dev
  `sandbox` Compose profile; `BINARY_STATIC_PROFILE` lives in `WORKER_PROFILES` only.
- `sandbox-images.lock` remains `{}` and `compose.prod.yaml` stays untouched until #215.

### Rejected
- **Running LIEF inside `worker-analysis` or `sandbox_tools/`:** `worker-analysis` holds database
  and Redis credentials and `sandbox_tools` stays standard-library-only (ADR 0016, ADR 0017).
- **Truncating ELF RPATH/RUNPATH arrays before evaluating safety:** a binary with 50 benign paths
  ahead of `.` or `/tmp` would silently bypass `binary.hardening.unsafe_rpath`.
- **Failing APK/IPA uploads in `binary-native`:** uploads for future mobile analyzers share the
  `/assets/upload-binary` route and `binary_static` profile (#101).

## Consequences
- `binary.native` produces static metadata (`Asset.details["binary"]`) and deterministic hardening
  findings inside isolated gVisor containers without outbound network access.
- Concurrent cancellations between job start and sandbox execution remain authoritative because
  `_prepare_run` locks `Scan` and `Job` before marking `ScanStatus.RUNNING`, and `_commit_output`
  re-locks both before persisting findings.
- Adding third-party component/CVE extraction (#104) or mobile analyzers (#105, #106) can extend
  the `analysis` queue and binary pipeline while keeping production deployment gated behind #215.
