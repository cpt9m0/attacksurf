# 0035. Secret scanning of uploaded codebases

- Status: accepted; amends [0016](0016-analysis-sandbox.md), [0017](0017-repository-fetching.md),
  [0027](0027-finding-lifecycle-and-scan-diff.md) and
  [0031](0031-open-analysis-queue-before-analyzers.md); amended by
  [0036](0036-binary-static-analysis.md) (`ScopeGuard.check` admits `binary` assets for
  networkless `analysis` scanners and `analysis.binary_static` runs in dev)
- Date: 2026-11-29

## Context
Uploaded codebases queue `analysis.code_scan`, but no task consumes it. Finding hardcoded secrets
with gitleaks (#212) is the first real sandbox analysis. It handles hostile archives and live
credentials, and four earlier decisions don't fit it. ScopeGuard refuses every `repo` asset
(0017). The worker is to read the sandbox's output as `ScanOutput` and never open artifact bytes
(0016). A changed line number would reopen a suppressed finding (0027). And 0031 brings the
sandbox to production with the first analyzer, but this one ships before production is ready.

## Decision

### Scope gate
- `ScopeGuard.check` admits a `repo` asset only for a scanner on the `analysis` queue with no
  network grant: `http` is `NONE`, `http_hosts` is empty, `dns_lookups` is 0, and
  `authoritative_dns`, `zone_transfer`, `rdap` and `tls` are off. The scanner registry refuses an
  `analysis` scanner with any of them. `binary` assets stay refused.
- This covers uploaded archives. ADR 0017's ownership check (#89) still gates a fetched repository
  before analysis.

### Worker role
- `worker-analysis` decrypts the artifact, checks its hash and stages it (ADR 0028). It never
  parses, lists or extracts it. This settles which process stages, which ADR 0028 left open.
- It loads the artifact with `get_scoped` and requires it to be live, of kind `REPO`, with an
  `asset_id` equal to both the job's `asset_id` and the scan's `root_asset_id`.
- The analyzer prints its own contract, not `ScanOutput`. The worker validates that untrusted JSON
  and builds `ScanOutput` from it. ADR 0016's output caps still apply.

### Running gitleaks
- A wrapper in `sandbox_tools` (standard library only) extracts the archive (ADR 0017) to
  `/scratch/src/tree`, runs `gitleaks dir /scratch/src` and strips `tree/` from reported paths.
  It scans the parent folder because gitleaks 8.30.1 always loads `<source>/.gitleaksignore`,
  whatever the flags say. The repository's file is thus only another file to scan.
- Configuration is ours: `--config` points to the image's file (`[extend] useDefault = true`),
  `--gitleaks-ignore-path` to an empty file, and `--ignore-gitleaks-allow` stops comments in the
  code from hiding matches. It runs in `/scratch` with no `GITLEAKS_*` variables.
- The JSON report goes to `--report-path /scratch/report.json` with `--exit-code 0`, so a non-zero
  exit is a tool failure.
- Only the current files are scanned. `git`, which ADR 0018 ships for history, comes with #216.

### Output contract v1
The wrapper prints one JSON document. A successful run has the following fields (the
`references` field was added in #96; the worker also accepts older output without it):

```json
{"version": 1, "status": "ok",
 "extraction": {"format": "zip", "files": 12, "total_bytes": 4096, "skipped": 1,
                "skipped_sample": [{"path": "docs/link", "reason": "symlink"}]},
 "findings": [{"rule": "aws-access-token", "path": "src/a.py", "line": 12,
               "preview": "AKIA…WXYZ", "sha256": "<64 lowercase hex>"}],
 "references": [{"host": "api.example.com", "scheme": "https", "port": null, "in_config": true}]}
```

Otherwise it is `{"version": 1, "status": "rejected" | "error", "reason": "<code>"}`.

- `findings` has one entry per match: the gitleaks rule ID, the path from the archive root, the
  1-based first line, the preview and the secret's hash (both below).
- `format` is `zip`, `tar`, `tar.gz`, `tar.bz2` or `tar.xz`. `files`, `total_bytes` and `skipped`
  count what was extracted and skipped. A skip reason is `symlink`, `hardlink`, `device`, `fifo`
  or `unsupported_type`.
- `rejected` codes: `invalid_name`, `unsafe_path`, `depth_cap`, `ratio_cap`, `total_size_cap`,
  `file_size_cap`, `entry_count_cap`, `duplicate_path`, `write_failed`, `encrypted_entry`,
  `unsupported_method`, `corrupt_archive`, `header_mismatch`, `unsupported_type`,
  `unknown_format`, `too_many_findings` and `output_too_large`.
- `error` codes: `io_error`, `tool_failed` and `invalid_report`.
- Exit codes are 0 for `ok`, 3 for `rejected` and 4 for `error`. The worker fails the job on any
  other code, or one that doesn't match `status`.
- Limits: 1000 matches (`too_many_findings`) and a 1 MiB document (`output_too_large`), with no
  partial result, since ADR 0027 could mark a dropped finding as fixed. `rule` matches
  `[a-z0-9-]{1,64}`. A match's `path` has at most 512 characters and a skipped one 256; a longer
  path is cut to fit, ending in `…`. `skipped_sample` has at most 50 entries.

### Redaction and keyed hash
- The preview of a secret of 16 or more characters is its first 4, `…` and its last 4. For 8 to 15
  characters it is `…` and the last 2. A shorter secret, or one containing `PRIVATE KEY`, gives
  `[redacted]`. The worker accepts no other preview shape.
- Before cutting or printing a path, the wrapper replaces every detected secret in it with that
  secret's preview.
- The raw secret never leaves the sandbox; gitleaks' report disappears with `/scratch`. `sha256`
  is the SHA-256 of the secret's UTF-8 bytes. The worker computes
  `HMAC-SHA256(k, org_id.bytes || bytes.fromhex(sha256))`, where `k` is derived from
  `APP_ENCRYPTION_KEY` by HKDF-SHA256 with `info=b"attacksurf/secret-hash/v1"`. It never stores or
  logs the unkeyed hash. The org ID makes one secret hash differently in each org. Without the
  key, the job fails with a fixed message.

### Finding identity
- There is one finding per asset, catalog rule and secret: `location` is `secret:<keyed hash>`.
  Evidence holds `secret_hash`, `preview`, `gitleaks_rule`, at most 20 `occurrences` (path, line,
  test-path flag), `occurrences_truncated` and `test_only`. If several gitleaks rules map to one
  finding, `gitleaks_rule` is the first in sorted order.
- For evidence with `secret_hash`, ADR 0027's material-change digest covers only `secret_hash` and
  `gitleaks_rule`. Moving a line or file neither reopens a suppressed finding nor creates one.
  A change of severity or confidence still reopens it.

### Task lifecycle
- The upload publishes the chain `analysis.code_scan → passive.diff → passive.finalize`, with
  `passive.fail_scan` as its error callback. One task doing all three could strand a scan: after
  the job commits as finished, a redelivery doesn't run it again. In a chain, that redelivery
  returns normally and the next step runs.
- **A repository scan completes only if its analysis job completed.** The chain also moves on
  after a failed, skipped or out-of-attempts job; that scan fails, so "not analyzed" never reads
  as "no secrets".
- Each artifact has one analysis job. An attempt first unstages any copy a crashed attempt left,
  then stages, runs the gate and scanner, and unstages in `finally`. No database transaction stays
  open during staging or the run. Results and the job's completion share one commit (ADR 0011).
- A missing or purged artifact, a failed artifact check, a timeout, too much output, invalid
  output, `rejected` or `error` fails the job and scan. The message is fixed text, with at most a
  reason code from the lists above, never tool output.
- An unreachable launcher, or its 503 (busy, or a failed run), is retried. Exhausted retries fail
  the scan.
- After a successful scan, the analysis task deletes the artifact (`analysis_complete`) only if
  `ARTIFACT_RETENTION_HOURS` is 0; otherwise the purge deletes it when due (ADR 0028). A failed
  deletion is logged and left to the purge, as is the artifact of a failed scan.
- Extraction results, including skips, go into the asset's details, within the 16 KiB cap.
- `finalize` still queues `ai.triage`. Until #98, repository findings are left out of triage and
  summary input, and a repository scan gets no summary. Every AI exit must still queue the email
  notification (ADR 0032).

### Time limits
| Limit | Value |
|---|---|
| Analyzer wall time | the lower of its own value and `SANDBOX_WALL_TIME_SECONDS` (default 600 s, ceiling 840 s); gitleaks: 180 s |
| Kill grace | 30 s |
| Scanner timeout | 240 s |
| Celery soft / hard limit | 300 / 330 s, which also covers staging and saving |
| Launcher client | 900 s per HTTP operation, not a total |

Every catalog analyzer must declare a wall time that fits. For gitleaks, run plus grace is 210 s
if the sandbox proxy responds promptly. Each launcher control call also has its own 30 s timeout.
If calls stall, the scanner timeout fails the job; it can't kill its thread, but the launcher
still enforces the wall time.

### Development only
- The analysis worker and sandbox run only in the dev `sandbox` Compose profile. Production waits
  for #215: `compose.prod.yaml` consumes no `analysis` queue and runs no `sandbox-*` service.
- The `code` scan profile is in `WORKER_PROFILES` only. #212 changes ADR 0031's guard test instead
  of removing it: only `code` selects analysis scanners, and it selects nothing else.

### Rejected
- **Parsing the archive or running gitleaks in the worker,** or sending it the raw secret: both
  put hostile input or live credentials beside DB and Redis credentials.
- **Finding identity from path and line:** ordinary edits would create duplicates.
- **Scanning `tree/` itself with an empty ignore file:** its `.gitleaksignore` would still apply.
- **Honoring `gitleaks:allow`:** whoever writes the code could hide a real secret.
- **Keeping partial results at a cap:** it needs a new "incomplete coverage" state in the diff.
- **Always deleting after analysis:** it would ignore the retention setting.
- **Skipping `ai.triage` for repository scans:** their notifications are queued by the AI phase.

## Consequences
- Rotating `APP_ENCRYPTION_KEY` changes every keyed hash, so findings are created again and their
  suppressions are lost.
- A suppressed secret stays suppressed when it moves or spreads, even from test to production code.
- The preview of a 16-character secret shows half of it.
- A repository over a limit gets no findings.
- gitleaks' default allowlists still apply. Some skip files by name, which the code's author
  controls: a path containing `gitleaks.toml`, a `.png` or `.pdf` file, or `node_modules/`.
- Production upload jobs stay `queued`. Once #215 consumes them, a job whose artifact was purged
  must fail cleanly.
- Dev still drops `binary_static` messages, which have no task.
- Secrets are never checked against provider APIs. See
  [0038](0038-repository-secret-suppression.md) for `.gitleaksignore` and contract v2 and
  [0039](0039-fetched-repository-analysis.md) for Git history analysis and contract v3.
