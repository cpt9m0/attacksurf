# Plan: PR 1, commit 1: `docs(security): record ADR 0035 for repository secret scanning`

> **Review gate: nothing is committed without the author's review.** Write the files, run the
> checks, then **stop** with the changes uncommitted in the working tree and hand them over. Run
> `git commit` only after the author has reviewed this diff and said to commit. Approving this plan
> is **not** that approval. `git push`, opening a PR and editing issue #212 each need their own
> OK. If the diff changes after review, show it again before committing.

Branch `212-secrets-adr` (already created from `main`) · `Refs #212` · follows `8eaaad0
ci(security): build sandbox images and test under runsc (#207)` (commit 1 of PR 1; see
`../212-code-secrets.md`).

## Purpose

**In plain words.** People can upload a codebase, but nothing reads it yet. Adding the first real
analysis changes several rules the project has already written down, so those changes are recorded
first. The record says who may handle an uploaded codebase, how a found secret is hidden and
recognised again, what happens when a scan fails, and why this runs only on developer machines for
now. This commit changes no behaviour. It guarantees nothing by itself: later work has to build
and test each rule.

**Technical.** Adds `docs/adr/0035-repository-secret-scanning.md` and amendment pointers to ADRs
0016, 0017, 0027 and 0031 (`AGENTS.md`: "Changing a decision means writing a new ADR"). The ADR
also fixes wrapper output contract v1, which the sandbox lane (PR 2) and the scanner lane (PR 4)
build against in parallel. It touches no source, test or config file. It is proven by reading each
rule against the code named under Reused code.

## Context
`main` has the sandbox chain, the safe extractor, encrypted artifacts with unused staging
primitives, and upload routes that queue `analysis.code_scan`. No task consumes that message.
PRs 2 to 6 build on this ADR, and PRs 2 and 4 need contract v1 before they start. It is a separate
commit so the rules can be reviewed before any code follows them.

Planning checked the overview against the code, the earlier ADRs and the gitleaks `v8.30.1`
source. Several points need to differ from the overview (decisions 2 to 8).

## Decisions
1. **Number 0035, amending four ADRs.** No local or remote branch has an ADR above 0034. Besides
   0016, 0017 and 0031, it amends **0027**: the overview's digest rule changes what counts as a
   material change. It also replaces 0016's "the worker validates stdout as `ScanOutput`": the
   wrapper prints contract v1, and the worker's parser builds `ScanOutput`. ADR 0028 left "which
   process stages" open, so 0035 settles it without amending 0028.
2. **Scan the folder above the extracted tree (corrects overview decision 4).** gitleaks always
   loads `<source>/.gitleaksignore`, whatever `--gitleaks-ignore-path` says (`cmd/root.go`,
   `Detector`). The wrapper extracts to `/scratch/src/tree` and runs `gitleaks dir /scratch/src`,
   so the repository's file is never at the source root and is scanned as an ordinary file. The
   wrapper strips the `tree/` prefix. #217 then has to opt in explicitly.
3. **Pass `--ignore-gitleaks-allow` (author's choice).** Without it, a `gitleaks:allow` comment in
   uploaded code hides a secret. Users suppress false positives in the app.
4. **Over a cap, the scan fails (author's choice).** More than 1000 matches, or a document over
   1 MiB, gives `status: "rejected"`. ADR 0027 would mark any dropped finding as fixed, and ADR
   0017 already fails the job on caps. `findings_truncated` leaves contract v1. Rejected: partial
   results with no coverage.
5. **Retention follows ADR 0028 (author's choice).** The task deletes the artifact
   (`reason="analysis_complete"`) only when `ARTIFACT_RETENTION_HOURS` is 0. Otherwise the purge
   deletes it when due. The overview and #212 delete it every time.
6. **Keep queueing `ai.triage` (corrects overview decision 10).** ADR 0032 queues the email
   notification at the AI phase's exits (plus a broker-failure fallback), so skipping triage would
   silence repository scans. PR 5's filter keeps repository findings out of the model, and every
   AI exit, including the summary skip, still queues the notification. ADRs 0029 and 0032 stay.
7. **Publish a chain at upload (corrects overview decision 10).** `mark_job_running` returns
   `None` for a finished job. If one task committed the job and then died before `finalize_scan`,
   the redelivery would do nothing and the scan would stay `running`. The upload publishes
   `analysis.code_scan → passive.diff → passive.finalize` with `passive.fail_scan` as the error
   callback, using `services.jobs.enqueue_workflow` with an empty header. A redelivered finished
   task returns normally, so the chain still moves on. Because it also moves on after a job that
   failed or was skipped, the ADR adds an invariant: **a repository scan completes only if its
   analysis job completed**. Otherwise it fails, so "not analysed" never reads as "no secrets".
8. **Two redaction defences (new).** A compromised or buggy wrapper must not be able to store a
   secret through `preview`, so the parser accepts only the three preview shapes. A file can be
   named after a secret, so the wrapper replaces any detected secret in a reported path with its
   preview.
9. **State the limits of the time chain.** 180 s run + 30 s kill grace = 210 s assumes a
   responsive proxy. Each launcher control call has its own 30 s timeout. If the calls stall, the
   240 s scanner timeout fails the job but can't kill its thread; the launcher still enforces the
   wall time. The client's 900 s is a per-operation HTTP timeout, not a total.
10. **Docs in this commit.** The five ADR files only, which is the size limit. `CHANGELOG.md` and
    `STATE.md` go in commit 2 of PR 1, so `finish-task` runs there.

## Requirements
- [ ] No commit, push, PR or issue edit happens without the author's review and OK (see the gate
      above).
- [ ] `docs/adr/0035-repository-secret-scanning.md` follows `docs/adr/0000-template.md`, with
      `Status: accepted; amends` and links to 0016, 0017, 0027 and 0031, and `Date:` the commit
      day.
- [ ] It covers all five #212 ADR tasks (gate, worker role, lifecycle and time limits, dedupe,
      dev-only).
- [ ] **Gate:** `ScopeGuard.check` admits `repo` only for an `analysis`-queue scanner with no
      network grant (`http` `NONE`, no `http_hosts`, `dns_lookups == 0`, no `authoritative_dns`,
      `zone_transfer`, `rdap` or `tls`). The registry also refuses such a grant. `binary` stays
      refused. This covers uploaded archives; ADR 0017's ownership check (#89) still gates fetched
      repositories before analysis.
- [ ] **Worker role:** `worker-analysis` decrypts, hash-checks and stages the artifact. It never
      parses, lists or extracts it. It loads the artifact with `get_scoped` and checks that it is
      live, of kind `REPO`, and that its `asset_id` equals the job's `asset_id` and the scan's
      `root_asset_id`.
- [ ] **gitleaks invocation:** our `--config` (`[extend] useDefault = true`), decision 2's layout,
      an empty `--gitleaks-ignore-path` file, `--ignore-gitleaks-allow`, the report on `/scratch`
      with `--exit-code 0`, cwd `/scratch`, no `GITLEAKS_*` variables. Tree only: no `git` until
      #216 (note against ADR 0018).
- [ ] **Contract v1**, exact keys:
      - ok: `{"version": 1, "status": "ok", "extraction": {"format", "files", "total_bytes",
        "skipped", "skipped_sample": [{"path", "reason"}]}, "findings": [{"rule", "path", "line",
        "preview", "sha256"}]}`;
      - otherwise: `{"version": 1, "status": "rejected" | "error", "reason": "<code>"}`;
      - exit code: 0 ok, 3 rejected, 4 error (as in `extract.py`). Any other code, or a mismatch
        with `status`, fails the job;
      - `format`: `zip`, `tar`, `tar.gz`, `tar.bz2`, `tar.xz`;
      - skip reasons: `symlink`, `hardlink`, `device`, `fifo`, `unsupported_type`;
      - `rejected` codes: the extractor's `invalid_name`, `unsafe_path`, `depth_cap`,
        `ratio_cap`, `total_size_cap`, `file_size_cap`, `entry_count_cap`, `duplicate_path`,
        `write_failed`, `encrypted_entry`, `unsupported_method`, `corrupt_archive`,
        `header_mismatch`, `unsupported_type`, `unknown_format`, plus `too_many_findings` and
        `output_too_large`;
      - `error` codes: `io_error`, `tool_failed` (non-zero gitleaks exit), `invalid_report`;
      - caps: at most 1000 matches; `rule` matches `[a-z0-9-]{1,64}`; finding `path` at most 512
        characters and skipped `path` at most 256 (longer paths are cut, with a marker); at most
        50 skipped entries; the document at most 1 MiB.
- [ ] **Preview:** 16 characters or more gives first 4 + `…` + last 4; 8 to 15 gives `…` + last 2;
      shorter, or containing `PRIVATE KEY`, gives `[redacted]`. Decision 8's two defences are
      stated.
- [ ] **Keyed hash:** `sha256` is the SHA-256 of the secret's UTF-8 bytes. The worker computes
      `HMAC-SHA256(k, org_id.bytes || bytes.fromhex(sha256))` with `k` derived from
      `APP_ENCRYPTION_KEY` by HKDF-SHA256, `info=b"attacksurf/secret-hash/v1"`. The raw secret
      never leaves the sandbox (the report on `/scratch` dies with it). The unkeyed hash is never
      stored or logged. Without a key the job fails with a fixed message.
- [ ] **Identity:** one finding per (asset, rule, secret), `location = "secret:<keyed hash>"`.
      When evidence has `secret_hash`, the material-change digest covers only `secret_hash` and
      `gitleaks_rule`. Severity and confidence changes still reopen, as in ADR 0027.
- [ ] **Lifecycle:** decisions 5 to 7, plus:
      - one job per artifact, so a staged copy left by a crashed attempt is unstaged before
        staging again, and every attempt unstages in `finally`;
      - no transaction stays open during staging or the run;
      - results and job `COMPLETED` share one commit (ADR 0011);
      - a missing or purged artifact, a mismatch, a timeout, output over the cap, invalid output
        and `rejected`/`error` fail the job and scan with fixed text, never tool output;
      - an unreachable launcher or a 503 (busy or failed run) is retried; exhausted retries fail
        the scan;
      - a failed run leaves the artifact for the purge; a failed delete is logged and retried by
        the purge;
      - extraction skips are stored in the asset's details, within the 16 KiB cap;
      - repository findings stay out of AI triage and summaries until #98.
- [ ] **Time limits:** a table with the analyzer wall time (`min(spec,
      SANDBOX_WALL_TIME_SECONDS)`; gitleaks 180 s; default 600 s, ceiling 840 s), kill grace
      30 s, scanner 240 s, Celery 300/330 s (which also covers staging and saving), client 900 s,
      and decision 9's limit. Every catalog analyzer must declare a wall time that fits.
- [ ] **Dev only:** `analysis.code_scan` runs only in the dev `sandbox` profile; production waits
      for #215. `compose.prod.yaml` consumes no `analysis` queue and runs no `sandbox-*` service.
      The `code` profile is in `WORKER_PROFILES` only. The ADR 0031 guard test is changed by #212,
      not removed: analysis scanners appear only in `code`, and `code` selects only them.
- [ ] **Consequences** records:
      - rotating `APP_ENCRYPTION_KEY` changes every hash, so findings are re-created and
        suppressions are lost;
      - a suppressed secret stays suppressed when it moves or spreads, including from test code to
        production code;
      - a preview of a 16-character secret shows half of it;
      - a very noisy repository gets no findings;
      - gitleaks' own default allowlists still apply;
      - production upload jobs stay `queued`; after #215, one whose artifact was purged must fail
        cleanly;
      - `binary_static` messages are still dropped in dev;
      - secret validity checks never happen, and history is #216.
- [ ] **Rejected** options: the overview alternatives replaced by decisions 2 to 7, parsing in the
      worker, and sending the raw secret to the worker.
- [ ] ADRs 0016, 0017, 0027 and 0031 gain only a pointer saying what 0035 amends. Their other
      text is unchanged.
- [ ] No source, test, config or compose file changes.

## Acceptance criteria
- [ ] **Contract:** each rule can be ticked against a later PR in the overview, and PRs 2 and 4
      can be built from contract v1 alone, without asking what a field means.
- [ ] **Contract (existing code):** the extraction keys, formats, skip reasons and rejected codes
      match `sandbox_tools/extract.py`.
- [ ] **Contract (gitleaks):** each flag exists in `v8.30.1`, and decision 2 matches
      `cmd/root.go`.
- [ ] **Negative:** no sentence allows a raw secret in output, evidence, logs, `Job.error` or the
      AI payload, or allows a scan to complete without a completed analysis job.
- [ ] **Tight fit:** `git status --short` outside `docs/plans/` shows exactly one new file and
      four modified files, all under `docs/adr/`, and about 200 changed lines or fewer.
- [ ] **Gate:** the full command below passes, and the commit passes the hooks without
      `--no-verify`.
- [ ] **Review:** the author reviewed the final diff and asked for the commit.

## Changes

### 1. `docs/adr/0035-repository-secret-scanning.md` (~170 lines, new)
- **Context:** uploads queue jobs nothing consumes; secret scanning is the first real analyzer;
  which rules in 0016, 0017, 0027 and 0031 it changes.
- **Decision:** subsections in this order: scope gate; worker role; gitleaks invocation; contract
  v1; redaction and keyed hash; finding identity; task lifecycle; time limits; dev only; rejected.
- **Consequences:** as in Requirements.

### 2. Pointers in the amended ADRs (~12 lines in total)
| File | Pointer says |
|---|---|
| `0016-analysis-sandbox.md` | A paragraph like the 0023 and 0034 ones: stdout is parsed from the analyzer's own contract; the worker decrypts and stages without parsing; wall time is per analyzer |
| `0017-repository-fetching.md` | Status: `ScopeGuard.check` now admits `repo` for sandbox scanners with no network grant |
| `0027-finding-lifecycle-and-scan-diff.md` | Status: the material-change digest for secret findings is narrowed |
| `0031-open-analysis-queue-before-analyzers.md` | Status (keeps the renumbering note): the first analyzer is dev-only, production waits for #215, and the guard test changes |

### 3. Tests
None: docs-only commit.

#### A. Happy path
None.

#### B. Boundary cases
None.

#### C. Invalid inputs
None.

#### D. Neighbor rejection and drift guards
None here. PRs 2 to 6 add the tests that hold each rule.

## Order of work (red → green)
1. **Plan files** (untracked, not part of this commit):
   - move this plan to
     `docs/plans/212-code-secrets/212-pr1-secrets-adr/01-adr-repository-secret-scanning.md`;
   - update `../212-code-secrets.md` so later plans don't copy replaced text: add the review gate
     to its header; apply decisions 1 to 9 to its decisions 1, 2, 3, 4, 8 and 10, Requirements,
     acceptance table and Verification; add commit 2 to PR 1; in PR 6, publish the chain from the
     uploads commit and drop "no triage for repo roots".
2. Re-check that 0035 is free on `origin` (`git fetch`, then `git ls-tree` per branch) and in open
   PRs.
3. Write the ADR, then the four pointers.
4. Gate:
   ```bash
   uv run pre-commit run --files docs/adr/0035-repository-secret-scanning.md \
     docs/adr/0016-analysis-sandbox.md docs/adr/0017-repository-fetching.md \
     docs/adr/0027-finding-lifecycle-and-scan-diff.md \
     docs/adr/0031-open-analysis-queue-before-analyzers.md
   uv run ruff check . && uv run ruff format --check . && uv run pyright \
     && uv run lint-imports && SCALE_BUDGET_SECONDS=180 uv run pytest
   ```
5. Self-review the diff against Requirements.
6. **Stop for the author's review.** Report the files, the line counts and the gate results. Do not
   commit.
7. Only after the author asks: commit with the subject above. The body says why: the rules for
   the first analyzer are agreed before code depends on them. Footer `Refs #212`, then
   `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`. Never `--no-verify`. Don't push.

## Reused code
- `docs/adr/0000-template.md`; pointer style from ADR 0016's header and the status lines of 0031
  and 0034.
- Read to check the ADR's claims (nothing is imported or changed):
  - `infra/scope_guard.py` (`_check_target`), `scanners/registry.py` (`MAX_TIMEOUT_SECONDS`);
  - `workers/base.TrackedTask`, `infra/scanner_runner.run_scanner`;
  - `sandbox_launcher/runner.py` (`KILL_GRACE_SECONDS`), `sandbox_launcher/proxy.py`
    (`CONTROL_TIMEOUT_SECONDS`), `infra/sandbox.py`, `config.py`
    (`SANDBOX_MAX_WALL_TIME_SECONDS`);
  - `sandbox_tools/extract.py`, `infra/crypto.EnvelopeCipher`;
  - `services/artifacts.py`, `services/jobs.py` (`mark_job_running`, `enqueue_workflow`),
    `workers/tasks/pipeline.py`, `services/scans.finalize_scan`;
  - `services/scan_results.py` (`_digest_json`, `_upsert_finding`), `services/scan_diff.py`;
  - `services/triage.py`, `services/summary.py`, `services/notifications.py`.

## Verification
- `git status --short` and `git diff --stat` list only the five ADR files outside `docs/plans/`.
- Every relative ADR link resolves.
- Compare contract v1's reason codes with `grep -n 'ArchiveRejected(\|skip(' extract.py` and the
  `_TAR_SKIPS`, `_MODE_SKIPS` and `_write_reason` definitions.

## Notes for later commits
- **Commit 2 of PR 1** (`CHANGELOG.md`, `STATE.md`): planned when the author asks. `STATE.md`
  still describes #207 as unmerged. The PR description says `Merge order: 1 of 6`.
- **Issue #212 (before the PR, with a separate OK):** the raw secret is dropped in the sandbox;
  wall time is per analyzer; the artifact is deleted only when retention is 0.
- **PR 2:** wrapper layout, flags, contract, exit codes, caps and path redaction.
- **PR 3:** gate, registry, hasher and digest rule.
- **PR 4:** parser with `extra="forbid"`, preview shapes and reason codes.
- **PR 5:** the AI filter; test that a repository scan still queues its notification with AI on,
  off and over budget.
- **PR 6:** uploads publish the chain; `analysis` counts in `_SCANNER_STAGES` and `finalize_scan`;
  test a redelivery after the results commit, and that a failed, skipped or out-of-attempts job
  never completes the scan. Delete the artifact only when retention is 0.
- **#215:** production must handle jobs queued before it was deployed.
