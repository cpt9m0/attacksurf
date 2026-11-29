# Plan: issue #212, scan uploaded codebases for hardcoded secrets (overview)

> **Commit plans:** this file is the overview only. **Write a commit plan only when the author asks
> for it**, one per request: never in batches, and never ahead of time or automatically before a
> commit. Each one uses `docs/plans/plan-template.md` and goes to
> `docs/plans/212-code-secrets/212-pr<N>-<slug>/NN-<slug>.md`, as for #84.
>
> **Review gate: nothing is committed without the author's review.** For every commit, write it, run
> the checks, then **stop** with the changes uncommitted and hand them over. Commit only after the
> author has reviewed that diff and asked for the commit; approving a plan is not that approval.
> Pushing, opening a PR and editing issues each need their own OK. If the diff changes after review,
> show it again. This holds for parallel lanes and their agents too, and every commit plan repeats
> it.
>
> **ADR 0035 is the source of truth.** Planning it replaced parts of this overview (the gitleaks
> layout and flags, contract v1, deletion, and the task lifecycle). Where the two differ, the ADR
> wins.

Six branches and six PRs, squash-merged. PRs 1 to 5 say `Refs #212`; PR 6 says **`Closes #212`**.
All dependencies (#84, #86, #87, #20) are closed, and #207 is merged into `main` (`8eaaad0`).

## Purpose

**In plain words.** People can already upload a codebase archive, but nothing reads it: the job
sits `queued` and the archive is purged after 24 hours. This issue adds the first real analysis.
A sealed sandbox with no network unpacks the archive and runs gitleaks over the files. The raw
secret never leaves the sandbox. What comes out is a short preview (`AKIA…WXYZ`) and a fingerprint
of the secret, and the app turns those into findings that a user can track, suppress and export.
If the same secret shows up again in a later scan, it stays one finding, even when it moved to
another line or file. It runs only in the dev stack. Production can't run it until #215 closes the
known sandbox gaps, and a test enforces that. It doesn't check whether a secret still works, and it
doesn't read git history.

**Technical.** ADR 0035 amends ADRs 0016, 0017, 0027 and 0031:
- ScopeGuard admits `repo` targets for `analysis`-queue scanners with an empty network grant.
- The worker decrypts and stages artifacts but never parses them.
- Each analyzer gets its own wall time, so the time limits nest.
- Findings dedupe on rule plus a keyed hash.
- The analysis stays dev-only.

New code:
- **Sandbox side:**
  - `sandbox_tools/secrets.py`: a standard-library wrapper that runs `extract` and then
    `gitleaks dir`, and prints one bounded JSON document (contract v1, fixed in the ADR);
  - `sandbox/images/gitleaks/`: the analyzer image;
  - a `gitleaks` entry in the launcher `CATALOG`.
- **App side:**
  - a `SecretHasher` domain port with an HMAC implementation in `infra/crypto.py`;
  - the `code.secrets.*` rules;
  - the scanner `code.secrets` in `scanners/code/`;
  - the use case `services/code_scans.run_code_scan`;
  - the Celery task `analysis.code_scan`.

Layer rules stay as they are:
- `sandbox_tools` imports only the standard library (an AST test and import-linter check it).
- Scanners reach the sandbox and the hasher only through `ScannerRuntime`.
- `ai` never imports artifact code.

## Context
**Already built:**
- The sandbox chain: `domain/sandbox.SandboxRunner`, `infra/sandbox.LauncherSandboxRunner`, the
  launcher, the proxy, and CI under `runsc`.
- The fixture image and the empty `sandbox-images.lock`.
- The extractor, `sandbox_tools/extract.py`.
- Encrypted artifacts with staging primitives (`services/artifacts.stage_artifact`,
  `ArtifactStore.unstage`), which nothing calls yet.
- Upload routes that create a `Scan` with `stats["artifact_id"]` and queue `analysis.code_scan`
  (`services/repos.py`).
- Finding dedupe and the scan diff (`domain/findings.finding_fingerprint`, `services/scan_diff`).

**Gaps found while exploring, all handled here:**
1. `ScopeGuard._check_target` (`infra/scope_guard.py:246`) refuses every `repo` asset.
2. `ScanContext` has no artifact ID, so a scanner can't know what to pass to `sandbox.run`.
3. The upload job has `scanner=None`, which breaks three things:
   - `run_check` can't load a scanner;
   - `scan_diff._SCANNER_STAGES` and `finalize_scan` ignore stage `analysis`, so findings would
     never be marked fixed;
   - `finalize_scan` always queues `ai.triage`.
4. The time limits don't nest. A scanner gets at most 240 s (`registry.MAX_TIMEOUT_SECONDS`), and
   Celery allows 300/330 s (`workers/base.TrackedTask`). The launcher runs for 600 s, up to 840 s,
   plus a 30 s kill grace, and the client waits 900 s.
5. No fallback rule exists: an unknown rule ID fails the job (`scan_results._validate_references`).
6. The evidence digest hashes the whole evidence dict (`scan_results._digest_json`). A line number
   in evidence would therefore reopen a suppressed finding after a line shift.
7. AI triage (`services/triage._untriaged`) and summaries (`services/summary._select_findings`) have
   no exclusion by asset type.
8. The image build context is the image's own folder (`scripts/build-sandbox-images.sh:63`), so no
   image can contain `sandbox_tools` yet.
9. Compose has no way to point the services at a locally built images lock.
10. No HMAC helper and no test-path flag exist anywhere.

## Decisions
1. **Time limits nest per analyzer.** `AnalyzerSpec` gains `wall_time_seconds: int | None`; the
   launcher uses `min(spec, SANDBOX_WALL_TIME_SECONDS)`. gitleaks gets 180 s. That gives
   180 s run + 30 s kill grace = 210 s, under the 240 s scanner timeout, under Celery's 300/330 s.
   The client's 900 s stays as a backstop. The 600 s default stays for heavier future analyzers,
   and each must declare a wall time that fits. The ADR records the chain, and a test checks every
   catalog entry against it. The 210 s assumes a responsive proxy: each launcher control call has
   its own 30 s timeout, and if they stall, the 240 s scanner timeout fails the job without being
   able to kill its thread. The client's 900 s is a per-operation HTTP timeout, not a total.
2. **The raw secret never leaves the sandbox** (a change to the #212 task text, applied with
   `gh issue edit` only after the author's separate OK; it is an outward action). The wrapper emits
   `preview` and `sha256` (an unkeyed SHA-256 of the secret, 64 hex), never the value.
   - The worker computes `HMAC-SHA256(k, org_id.bytes || bytes.fromhex(sha256))`, where
     `k = HKDF(APP_ENCRYPTION_KEY, info=b"attacksurf/secret-hash/v1")` (the same HKDF pattern as
     `EnvelopeCipher`).
   - The org ID is mixed in so the same secret in two orgs gives unrelated hashes.
   - The unkeyed SHA-256 is dropped in the parser, never stored or logged.
   - The ADR states the cost: rotating `APP_ENCRYPTION_KEY` changes every hash, so findings are
     re-created and suppressions are lost.
3. **Wrapper output contract v1, fixed in ADR 0035 so PRs 2 and 4 can proceed in parallel:**
   ```json
   {"version": 1, "status": "ok",
    "extraction": {"format": "zip", "files": 0, "total_bytes": 0, "skipped": 0,
                   "skipped_sample": [{"path": "…", "reason": "symlink"}]},
    "findings": [{"rule": "aws-access-token", "path": "src/a.py", "line": 12,
                  "preview": "AKIA…WXYZ", "sha256": "<64 hex>"}]}
   ```
   Or `{"version": 1, "status": "rejected" | "error", "reason": "<code>"}`. ADR 0035 lists the
   reason codes, formats and skip reasons. Exit codes are 0 ok, 3 rejected, 4 error.
   - **Caps:**
     - at most 1000 matches and a 1 MiB document (well under the 2 MiB stdout cap). Over either,
       the result is `rejected` (`too_many_findings`, `output_too_large`) and the scan fails.
       Nothing is truncated, because ADR 0027 would mark a dropped finding as fixed;
     - `rule` matches `[a-z0-9-]{1,64}`;
     - finding `path` at most 512 characters and skipped `path` at most 256 (longer paths are cut,
       with a marker), and at most 50 skipped entries.
   - **Preview:**
     - a secret of 16 characters or more shows its first 4, `…` and its last 4;
     - one of 8 to 15 characters shows `…` and its last 2;
     - shorter secrets, and anything containing `PRIVATE KEY`, show `[redacted]`.
   - **Redaction defences:** the parser accepts only those three preview shapes, and the wrapper
     replaces any detected secret in a reported path with its preview.
4. **gitleaks runs with our config and cwd, never the repository's.** The wrapper extracts to
   `/scratch/src/tree` and runs
   `gitleaks dir /scratch/src --config /opt/gitleaks/gitleaks.toml` (`[extend] useDefault = true`),
   then strips the `tree/` prefix from paths. It scans the parent folder because gitleaks always
   loads `<source>/.gitleaksignore`, whatever `--gitleaks-ignore-path` says. With:
   - the report written to `--report-path /scratch/report.json` with `--exit-code 0`;
   - `--gitleaks-ignore-path` set to an empty file in the image (#217 owns `.gitleaksignore`);
   - `--ignore-gitleaks-allow`, so a comment in uploaded code can't hide a secret;
   - cwd `/scratch` and a minimal environment (no `GITLEAKS_*`).

   Tree-only `dir` mode needs no `git`. ADR 0018 notes git for #216, and the ADR says so.
5. **Dedupe identity is the keyed hash.** One finding per (asset, rule, secret):
   - `RawFinding.location = "secret:<64-hex keyed hash>"`. This is the only scanner-controlled part
     of `finding_fingerprint`, so no schema change is needed.
   - Occurrences of one secret are grouped. Evidence is RAW
     `{secret_hash, preview, gitleaks_rule, occurrences[≤20 {path, line, test_path}],
     occurrences_truncated, test_only}`.
   - `_digest_json` gets a special case like `vuln_set_sha256`: when `secret_hash` is present, the
     digest covers only `secret_hash` and `gitleaks_rule`. A line or file move then neither reopens
     a suppressed finding nor creates a new one.
6. **Rules.** `domain/rules/code.py` (`CODE_RULES`) adds:
   - `code.secrets.aws_access_key`, `github_token`, `gitlab_token`, `private_key`,
     `slack_webhook`, `slack_token`, `stripe_key`, `google_api_key`, `generic_api_key`;
   - the fallback `code.secrets.other`, with `remediation_context["gitleaks_rule"]`.

   The map from gitleaks rule IDs to these lives in the scanner module, and anything unmapped goes
   to the fallback. Severity is the rule default; `test_only` doesn't change it in this issue (#99).
7. **Test and fixture paths are marked, not dropped.** A finding counts as under a test path when:
   - a path segment is in `{test, tests, __tests__, spec, specs, fixture, fixtures, testdata,
     test_data, mocks, __mocks__}`, or
   - the file name matches `test_*`, `*_test.*`, `*.test.*` or `*.spec.*`.

   The rule is a pure function with a table test.
8. **Layering of the hasher.** `domain/secrets.py` holds a `SecretHasher` protocol and an
   `UnconfiguredSecretHasher`, which raises `ScannerError`.
   - `infra/crypto.HmacSecretHasher` implements it.
   - `ScannerRuntime` gets a `secret_hasher` slot. ScopeGuard hands over the real one only when
     `grant.sandbox_analyzers` is non-empty.
   - `workers/runtime` builds it from `Settings.app_encryption_key_bytes`.
   - Without a key, the job fails with a fixed message.
9. **ScopeGuard rule.** `_check_target` gets a `REPO` branch:
   - it requires `scanner.queue == "analysis"` and an empty network grant (`http NONE`, no
     `http_hosts`, `dns_lookups == 0`, no `authoritative_dns`/`zone_transfer`/`rdap`/`tls`);
     anything else is a `ScopePolicyError`;
   - it skips `_target_host` for repos;
   - `binary` stays refused;
   - `registry.register` also refuses an analysis scanner with a network grant (defense in depth).
10. **Lifecycle: a chain published at upload** (no chord: one scanner, one asset):
    - **Chain:** `analysis.code_scan → passive.diff → passive.finalize`, with `passive.fail_scan`
      as the error callback (`jobs.enqueue_workflow` with an empty header). One task doing it all
      would strand a scan: `mark_job_running` skips a finished job, so a redelivery after the
      results commit would never reach `finalize_scan`. A redelivered finished task returns
      normally, so the chain still moves on.
    - **Invariant:** because the chain also moves on after a failed, skipped or out-of-attempts
      job, a repository scan completes only if its analysis job completed. Otherwise it fails.
    - **Load and check:** `analysis.code_scan` (`TrackedTask`, `mark_completed=False`, default
      300/330 s) calls `run_code_scan`, which loads the job and scan with `get_scoped`. It reads
      `stats["artifact_id"]` and loads the artifact with `get_scoped`. It checks that the artifact
      is live, `kind == REPO`, and that `artifact.asset_id == job.asset_id == scan.root_asset_id`.
      A mismatch fails the job with a fixed message.
    - **Run:** the scan is marked running and the session rolled back before I/O. Any leftover
      staged copy from a crashed attempt is unstaged. Then the artifact is staged, the gate checks
      and the scanner runs, and the artifact is unstaged in `finally`.
    - **Persist:** `persist_scan_output` and job `COMPLETED` share one commit. The chain then runs
      `diff_scan` and `finalize_scan`, where `analysis` counts as a scanner stage. Repo roots still
      get `ai.triage`: ADR 0032 queues the email notification at the AI phase's exits, and the
      decision 12 filter keeps repo findings away from the model.
    - **Clean up:** the analysis task deletes the artifact
      (`delete_artifact(reason="analysis_complete")`) only when `ARTIFACT_RETENTION_HOURS` is 0
      (ADR 0028). Otherwise the purge deletes it when due. A failed delete is logged and the purge
      retries it.
    - **Failure:** a timeout, oversized or malformed output, or a wrapper `rejected`/`error` fails
      the job and the scan with a fixed `ScannerError` text (the reason code comes from a fixed
      set, never tool output). The artifact is left for the purge, so nothing is lost before the
      user can re-upload.
    - **Retry:** launcher 503 becomes a `TransientJobError`, which Celery retries.
    - Uploads now name the scanner on the job (`AnalysisRequest.scanner`), so the diff can mark
      findings fixed.
11. **Extraction skips are reported.** They go into
    `AssetObservation(details={"secrets_scan": {format, files, total_bytes, skipped,
    skipped_sample}})` and are capped at 16 KiB (ADR 0017: "reported with the results"). Their
    paths are untrusted and stay escaped.
12. **AI exclusion is a filter at the two choke points:**
    - `_untriaged` and `_select_findings` exclude `Asset.type in (REPO, BINARY)`;
    - `run_summary` skips repo roots;
    - every AI exit, including that skip, still queues the scan notification;
    - #98 and #99 lift it later.
13. **Image build context.** The build script builds from the repo root with
    `-f sandbox/images/<name>/Dockerfile`. Each image has an allow-list
    `Dockerfile.dockerignore` (`*`, then `!sandbox/images/<name>/`, plus
    `!src/attacksurf/sandbox_tools/` where needed), so `.env` and secrets can't enter a context.
    - The gitleaks image copies `sandbox_tools` to `/opt/tools/attacksurf/sandbox_tools` with an
      empty `attacksurf/__init__.py`, and runs it with `python -I -m`.
    - The base is the same pinned `python:3.15-slim@sha256:…` as the fixture and the root
      `Dockerfile`.
    - gitleaks: the linux x64 release tarball, pinned by version and SHA-256, from a release at
      least two weeks old (ADR 0018). The pin is v8.30.1, as in `.pre-commit-config.yaml`, if it
      still meets the age rule; check the date when implementing.
    - `TMPDIR=/scratch`, `USER 65532:65532`, license texts in `/usr/share/licenses/`, and a new
      root `NOTICE`.
14. **Local images lock for dev.**
    - `scripts/build-sandbox-images.sh --write-lock .sandbox/images.lock` writes
      `{name: image id}` for the images it built. `.sandbox/` is gitignored.
    - Proxy and launcher get `SANDBOX_IMAGES_LOCK: ${SANDBOX_IMAGES_LOCK:-sandbox-images.lock}` and
      `./.sandbox:/app/.sandbox:ro`. `make sandbox-images` writes the lock.
    - The committed `sandbox-images.lock` stays `{}` until #215, with a guard test.
15. **No committed fake secrets.** The repo runs gitleaks in pre-commit and CI, so:
    - every key is generated at test time (for AWS, `"AKIA" + 16 random chars of [A-Z2-7]`);
    - parser unit tests use only previews and SHA-256 values.
16. **Docs are split per the commit-size rule.** `docs/development.md` comes with PR 2 and
    `docs/scanners.md` with PR 4 (`test_docs_sync` requires it). The rest comes in PR 6 as two
    commits: architecture/security, then CHANGELOG/STATE/AGENTS.

## Requirements
- [ ] ADR 0035 exists and covers all five #212 ADR tasks plus decisions 1 to 4. ADRs 0016, 0017,
      0027 and 0031 point to it.
- [ ] The wrapper output matches contract v1. It never contains a raw secret, and invalid or
      oversized tool output gives `status: "error"`.
- [ ] `CATALOG` contains `gitleaks` with a wall time and limits that fit the time chain. The
      committed lock stays `{}`.
- [ ] ScopeGuard admits `repo` only for analysis scanners without a network grant. The registry
      refuses analysis scanners that have one.
- [ ] Findings: `location == "secret:<keyed hash>"`, the evidence holds only the preview, the hash,
      the rule and the occurrences, and every gitleaks rule maps to a catalog rule (fallback
      included).
- [ ] `run_code_scan` enforces tenant, asset and kind, and unstages in `finally`. Timeouts and
      oversized output fail the job and scan. The artifact is deleted after a successful scan only
      when retention is 0.
- [ ] A redelivery after the results commit still reaches diff and finalize, and a scan completes
      only if its analysis job completed.
- [ ] `code` is in `WORKER_PROFILES` only. The guard test checks `PROFILES` and `WORKER_PROFILES`:
      analysis scanners appear only in `code`, and `code` selects only analysis scanners.
- [ ] Repo findings never reach triage or summary input.
- [ ] `compose.prod.yaml` consumes no `analysis` queue and runs no `sandbox-*` service (test).
- [ ] Every stale "#87/#101 will register" line is gone: `compose.yaml:153-155`,
      `docs/architecture.md:6,544,601-602,616-617`, `docs/security.md:54-55,61`,
      `services/uploads.py:43-46` and `scanners/profiles.py:6-9`.

## Acceptance criteria (issue → proof)
| #212 criterion | Proof | PR |
|---|---|---|
| A fake AWS key gives `code.secrets.aws_access_key`, and the key is absent from evidence, logs, the job row, the CSV export and the AI payload | `tests/integration/workers/test_code_scan_leaks.py`. A fake sandbox emits contract-v1 output for a key generated at test time, and each sink is checked for both the raw key and its unkeyed SHA-256 (structlog capture, `Job.error`, `export_findings`, `build_asset_batch`/summary input) | 6 |
| The same secret across two scans gives one finding | Same file: two scans, a line moved and a file renamed; the test asserts one finding, and a suppressed one is not reopened | 6 (digest rule from 3) |
| A scanner on another queue can't scan a repo | `tests/unit/infra/test_scope_guard.py` repo cases | 3 |
| A scanner with a network grant can't scan a repo | Same file, parametrized over every network flag; also the registry test | 3 |
| A job for another org's artifact can't scan it | `tests/integration/services/test_code_scans.py`: tenant isolation, wrong asset, wrong kind, deleted artifact | 6 |
| Under `runsc`, the gitleaks image finds a generated key | `tests/integration/sandbox/test_gitleaks.py` (marker `sandbox_runtime`, run in the `sandbox (runsc)` CI job); it also proves the raw key is absent from stdout and that a repo `.gitleaks.toml`, a root `.gitleaksignore` and a `gitleaks:allow` comment are all ignored | 2 |
| Production can't run analysis scans | `tests/unit/test_production_workers.py` | 6 |
| **Gate** (every commit) | `ruff check`, `ruff format --check`, `pyright`, `lint-imports` and `pytest` (≥ 80%), with hooks and no `--no-verify` | all |

## Changes: PRs and commits
Size rule (memory): at most 5 non-test files per commit (about 8 with tests), about 150 to 200
non-test lines, one idea each, tests first. Each PR stays at or under about 400 changed lines,
excluding tests. Each PR's last commit adds its `CHANGELOG.md` line and its `STATE.md` lane line.

### PR 1 · `212-secrets-adr` · `docs(security): record ADR 0035 for repository secret scanning`
| # | Commit | Non-test files |
|---|---|---|
| 1 | `docs(security): record ADR 0035 for repository secret scanning` | `docs/adr/0035-repository-secret-scanning.md`, pointers in ADR 0016, 0017, 0027, 0031 |
| 2 | `docs(agents): hand off ADR 0035` | `CHANGELOG.md`, `STATE.md` |

Before the PR: with your OK, update the #212 text with `gh issue edit`: the raw secret is dropped in
the sandbox (decision 2), the wall time is per analyzer, and the artifact is deleted only when
retention is 0.

### PR 2 · `212-gitleaks-image` · `feat(security): add the gitleaks analyzer image` (sandbox lane)
| # | Commit | Non-test files |
|---|---|---|
| 1 | `build(infra): build sandbox images from the repository root` | `scripts/build-sandbox-images.sh`, `sandbox/images/fixture/Dockerfile`, `sandbox/images/fixture/Dockerfile.dockerignore`, `.github/workflows/sandbox-images.yml` (path filter adds `sandbox_tools/**`) |
| 2 | `feat(security): add the secret scan wrapper to sandbox tools` | `src/attacksurf/sandbox_tools/secrets.py` (tests drive it with a fake `gitleaks` script, via a `--gitleaks` path argument whose default is the image path) |
| 3 | `build(security): add the gitleaks analyzer image` | `sandbox/images/gitleaks/Dockerfile`, `…/gitleaks.toml`, `…/gitleaksignore` (empty), `…/Dockerfile.dockerignore`, `NOTICE` |
| 4 | `feat(infra): add gitleaks to the analyzer catalog` | `sandbox_launcher/catalog.py` (`wall_time_seconds`, the `gitleaks` spec), `sandbox_launcher/server.py` (uses the shorter wall time) |
| 5 | `feat(infra): let dev compose use a locally built images lock` | `scripts/build-sandbox-images.sh` (`--write-lock`), `Makefile`, `compose.yaml`, `.gitignore`, `.env.example` |
| 6 | `test(security): find a generated key with gitleaks under runsc` | `.github/workflows/ci.yml` (builds both images); tests in `tests/integration/sandbox/` |
| 7 | `docs(infra): document building and running the gitleaks analyzer` | `docs/development.md`, `CHANGELOG.md`, `STATE.md` |

Tests per commit:
- 1: `tests/unit/test_sandbox_images.py`, checking every image has an allow-list dockerignore.
- 2: unit tests for every cap, the preview table, the reject/error paths, and "no raw secret in
  output".
- 3: image tests for the digest base, the version plus SHA-256, `TMPDIR`, `USER`, license copies,
  and that `NOTICE` lists every image.
- 4: every catalog wall time plus grace stays under the scanner ceiling.
- 5: `tests/unit/test_sandbox_compose.py` setting sets, and the committed lock stays `{}`.

### PR 3 · `212-secret-gate` · `feat(security): gate repo targets and hash secrets` (app lane)
| # | Commit | Non-test files |
|---|---|---|
| 1 | `feat(security): let ScopeGuard admit repo targets for sandbox scanners` | `infra/scope_guard.py`, `scanners/registry.py` |
| 2 | `feat(security): add keyed hashing for secret findings` | `domain/secrets.py`, `domain/net.py` (runtime slot), `infra/crypto.py`, `infra/scope_guard.py`, `workers/runtime.py` |
| 3 | `fix(scanners): keep line shifts from reopening secret findings` | `services/scan_results.py` (`_digest_json`), plus `CHANGELOG.md` and `STATE.md` |

### PR 4 · `212-secrets-scanner` · `feat(scanners): add the code.secrets scanner` (stacked on PR 3)
| # | Commit | Non-test files |
|---|---|---|
| 1 | `feat(scanners): add code.secrets rules` | `domain/rules/code.py`, `domain/rules/__init__.py`, `docs/scanners.md` (rule rows) |
| 2 | `feat(scanners): parse secret scan output into redacted findings` | `scanners/code/secrets_output.py`: the pydantic contract v1 (`extra="forbid"`), the rule map, test paths, grouping, evidence and location |
| 3 | `feat(scanners): add the code.secrets scanner and code profile` | `scanners/code/secrets.py`, `domain/scanners.py` (`ScanContext.artifact_id`), `scanners/profiles.py`, `workers/app.py` (plugin import), `docs/scanners.md` (scanner and profile rows), plus `CHANGELOG.md`/`STATE.md` |

Commit 3 also changes the guard in `tests/unit/scanners/test_profiles.py` (Requirements).

### PR 5 · `212-ai-skip-repos` · `feat(ai): keep repository findings out of triage and summaries`
| # | Commit | Non-test files |
|---|---|---|
| 1 | `feat(ai): keep repository findings out of triage and summaries` | `services/triage.py` (`_untriaged`), `services/summary.py` (`_select_findings`, skip repo roots), `CHANGELOG.md`, `STATE.md` |

Tests copy `test_info_findings_are_sent_only_when_included` in `tests/integration/services/test_triage.py`
and `test_summary_jobs.py`.

### PR 6 · `212-code-scan-task` · `feat(workers): run secret scans on uploaded codebases` (joins the lanes)
| # | Commit | Non-test files |
|---|---|---|
| 1 | `feat(workers): name the scanner on analysis jobs` | `services/uploads.py` (`AnalysisRequest.scanner`, publishes the chain, docstring), `services/repos.py`, `services/scan_diff.py` (`analysis` stage) |
| 2 | `feat(workers): add the code scan use case` | `services/code_scans.py`, `services/scans.py` (`finalize_scan`: `analysis` stage; never completes a scan whose analysis job didn't complete) |
| 3 | `feat(workers): register the analysis.code_scan task` | `workers/tasks/analysis.py`, `workers/app.py` (`TASK_MODULES`), `compose.yaml` (stale comment) |
| 4 | `test(workers): prove a fake AWS key never leaks from a code scan` | tests only (the leak and dedupe acceptance tests) |
| 5 | `test(infra): keep analysis scans out of production compose` | tests only (`tests/unit/test_production_workers.py`) |
| 6 | `docs(security): describe secret scanning in architecture and security docs` | `docs/architecture.md`, `docs/security.md` |
| 7 | `docs(agents): record secret scanning and close issue 212` | `AGENTS.md` (`scanners/code/`, `SecretHasher`), `CHANGELOG.md`, `STATE.md`, `.claude/skills/add-scanner/SKILL.md` if the analysis-scanner pattern needs a line; footer `Closes #212` |

Tests for commit 2 go in `tests/integration/services/test_code_scans.py`: tenant isolation, wrong
asset or kind, `unstage` on every path, deletion with `analysis_complete` only when retention is 0,
timeout or oversized output fails, 503 retries, a redelivery after the results commit, and a failed,
skipped or out-of-attempts job never completing the scan. Commit 1's tests check the published
chain. Commit 3's tests check queue routing and that `on_failure` fails the scan. The commit plans
must check each PR 6 commit against the size limit again, since the chain adds work to commits 1
and 2.

## Order of work and parallel lanes
```
PR 1 (ADR 0035, contract v1)
  ├── Lane A: PR 2  sandbox image + wrapper + catalog      (sandbox/, sandbox_tools/, sandbox_launcher/, compose.yaml, ci.yml)
  ├── Lane B: PR 3 → PR 4  gate + hasher → rules/parser/scanner (infra/, domain/, scanners/, scan_results.py, docs/scanners.md)
  └── Lane C: PR 5  AI exclusion                            (services/triage.py, services/summary.py)
                └──────── all merged ────────→ PR 6  task + lifecycle + acceptance + docs (Closes #212)
```
- **Start:** lanes A, B and C start as soon as PR 1's text is agreed. They can be drafts before it
  merges, since contract v1 and decisions 1 to 15 are fixed. The lanes share no source file.
  `CHANGELOG.md` and `STATE.md` conflicts are trivial: keep `main`'s copy and re-add the lane's
  line.
- **Stacking:** PR 4 is a draft on PR 3 and is rebased onto `main` once PR 3 merges. PR 6 can be a
  draft on PR 4 early. It needs only `FakeSandboxRunner`, not the real image, but it closes the
  issue, so it merges last.
- **Merge order:** PR 1 first, PR 4 after PR 3, and PR 6 last. PRs 2, 3 and 5 can merge in any
  order between them. Record it in each PR description (`Merge order: N of 6 …`) and in a
  `## Merge order` checklist on #212 (an outward edit, so with your OK).
- **Parallel mechanics:**
  - **Worktrees:** one git worktree per lane (`git worktree add ../attacksurf-212-<lane>
    <branch>`), or agents with `isolation: "worktree"`.
  - **Test databases:** each lane uses its own test database (`TEST_DATABASE_URL=…/attacksurf_test_<lane>`),
    so parallel `pytest` runs don't collide.
  - **Lane A** needs Docker. Its `runsc` tests run in CI (`sandbox (runsc)`), or locally with
    `make sandbox-test`.
- **Commit plans:** written only when the author asks, one at a time. Writing a plan doesn't start
  its implementation, and finishing a commit doesn't start the next commit's plan. This holds for
  parallel lanes and their agents too.
- **Per commit, once its plan exists and the author asks to implement it:** write the tests first
  (red), implement (green), run the gate, then `finish-task` on each PR's last commit, then
  `pre-pr-check`. Open the PR as a draft until checks pass, and push with
  `SCALE_BUDGET_SECONDS=180 git push`.

## Reused code
- **Sandbox:**
  - `sandbox_tools/extract.extract_archive` and its CLI JSON (status, `skipped_sample`);
  - `sandbox_launcher/catalog.AnalyzerSpec`, `SandboxLimits`, `load_catalog`;
  - `sandbox_launcher/__main__.select_specs`.
- **Images and CI:** the `sandbox/images/fixture/Dockerfile` base digest,
  `scripts/build-sandbox-images.sh`, and the `tests/integration/sandbox/conftest.py` fixtures (real
  proxy and launcher in-process, temp lock).
- **Ports:** `domain/sandbox.SandboxRunner` / `SandboxResult` (`timed_out`, `output_exceeded`),
  `infra/scope_guard._GuardedSandbox`, `workers/runtime.sandbox_runner` / `artifact_store` /
  `scanner_gate`.
- **Crypto:** the `infra/crypto.EnvelopeCipher` HKDF pattern and
  `config.Settings.app_encryption_key_bytes`.
- **Artifacts:** `services/artifacts.stage_artifact`, `delete_artifact(reason=…)`,
  `ArtifactStore.unstage`, `infra/db/tenancy.get_scoped`.
- **Scan pipeline:** `services/scanner_jobs.run_check` (shape of the gate, run and persist flow),
  `infra/scanner_runner.run_scanner`, `services/scan_results.persist_scan_output`,
  `services/scan_diff.diff_scan`, `services/scans.finalize_scan` / `fail_job_scan`.
- **Workers:** `workers/base.TrackedTask`.
- **Rules:** `domain/rules/catalog.Rule`, `build_catalog`, and `web.py` as the rule-style example.
- **Tests:** `tests/scanner_fixtures.FixtureGate` / `FakeSandboxRunner`, `tests/fakes.FakeArtifactStore` /
  `FakeQueue`, `tests/integration/factories`, the `pipeline_env` fixture in
  `tests/integration/workers/test_pipeline.py`, and `tests/unit/test_sandbox_compose.py` /
  `test_production_workers.py` (compose rendering).

## Verification
- **Every commit:**
  ```bash
  uv run ruff check . && uv run ruff format --check . && uv run pyright \
    && uv run lint-imports && uv run pytest
  ```
  Coverage must stay ≥ 80%.
- **PR 2:**
  - `make sandbox-images` writes `.sandbox/images.lock`, and `make sandbox-test` passes locally
    under `runc`;
  - the `sandbox (runsc)` CI job passes with `SANDBOX_EXPECT_RUNTIME=runsc`;
  - scratch check: drop the `--config` flag and confirm the "repo config is ignored" test fails.
- **PR 3, scratch mutations:**
  - give the test scanner `dns_lookups=1` and confirm the repo gate refuses it;
  - remove the `_digest_json` special case and confirm the line-shift test reopens.
- **PR 6, end to end in dev:**
  - `make sandbox-images`, then `make up` with the `sandbox` profile and `.env` pointing at
    `.sandbox/images.lock`;
  - upload a zip holding a freshly generated `AKIA…` key;
  - check that the scan completes, the finding shows `AKIA…` plus the last 4, the artifact is
    deleted with retention 0 (`artifact.deleted`, reason `analysis_complete`), and `grep` over the
    container logs
    and a DB dump finds no key;
  - drive the UI with Playwright for the findings list and the CSV export.
- **After each merge:** CI on `main` passes. After PR 6, #212 is closed and the #92 checklist is
  ticked.

## Notes for later work
- **#215 (prod):**
  - replaces PR 6's prod-guard test with prod isolation tests;
  - fills the production lock from CI-pushed digests (adds `packages: write` to a main-only job in
    `sandbox-images.yml`);
  - adds the three services to `compose.prod.yaml`.
- **#216 (history):** adds `git` (GPL-2.0, `NOTICE`) to the gitleaks image and uses
  `gitleaks git`. It reuses contract v1, with a `commit` field added as a v2.
- **#217:** wires `.gitleaksignore` by replacing the empty ignore file. Decision 4 makes that an
  explicit change.
- **#98 / #99:** lift the PR 5 filter, and use `test_only` in triage.
- **Open threads to file separately, not in #212:** the compose `/run` socket-mount gap (#215
  covers it), and stray-container cleanup (#213).
