# 0038. Repository-declared secret suppression

- Status: accepted; amends [0035](0035-repository-secret-scanning.md) and
  [0027](0027-finding-lifecycle-and-scan-diff.md)
- Date: 2026-12-01

## Context

A repository can name known false positives in `.gitleaksignore` (#217), but an untrusted
upload must not be able to silently remove a match from the scanner report.

## Decision

- Keep gitleaks on the fixed configuration and empty ignore file. Inside the sandbox, read
  only the root `.gitleaksignore` in the extracted tree, never a symlink. Match the exact
  repository-relative path, gitleaks rule and 1-based line before redaction. For archive/tree
  scans, an optional commit prefix on a git fingerprint is dropped because the tree has no
  commit context. Blank lines, full-line comments, and invalid entries have no effect.
- Cap the file at 256 KiB and 5,000 unique valid entries. If it exceeds either limit, apply
  none of its entries and report `ignore_file_ignored`.
- Contract v2 adds `suppressed` (boolean) and `suppression_reason` (`gitleaksignore` or null)
  per match, plus a total `suppressed` count of matching results before grouping. The worker
  accepts v1 during upgrades; a v1 result has no suppression count. Only suppression metadata
  leaves the sandbox, not the uploaded lines or fingerprints. Existing evidence redaction
  and hashing still apply.
- Store source suppression as a flag and reason, not a `FindingStatus`. The finding and its
  evidence remain visible with the normal workflow status. Identity and deduplication do not
  change: all matches in a group must be ignored to mark a finding as suppressed. The latest
  re-observation replaces source suppression (and clears it if the finding is live again),
  without substituting a repository declaration for a user's triage decision. Auto-fix and
  regression transitions skip source-suppressed rows, and AI triage does not select them.
  Record suppression on the scan's observation too: a delayed diff or triage run must not
  interpret an ignored observation as live just because a newer scan cleared the flag.
- Display the count and any ignore-file limit warning from the scan's own stats, not from
  mutable asset metadata that might already reflect a different scan.

## Consequences

A source-suppressed finding missing from a subsequent scan stays visible with its last known
flag and reason; absence does not mark it fixed. A repository edit can annotate a real leak,
but cannot remove it from the results or assign a workflow status.
