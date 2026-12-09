# 0039. Analysis of verified fetched repositories

- Status: accepted, extends [0017](0017-repository-fetching.md),
  [0035](0035-repository-secret-scanning.md) and [0038](0038-repository-secret-suppression.md)
- Date: 2026-12-09

## Context

A credential removed from the current tree can still be recovered from Git history. The fetch
worker already stores a shallow pack and the verifier checks the advertised commit inside the
sandbox. The code profile needs to consume that same artifact.

## Decision

- The fetch task publishes one ordered workflow. Public repositories start with ownership
  verification of the exact pack and advertised revision. Successful verification commits the
  artifact and revision authorization before the analysis tasks run. A failed or stale check
  deletes the artifact and prevents analysis. Replaying a committed verification job continues
  the chain with the existing analysis jobs. A linked GitHub App installation can supply
  authorization when the pack was fetched with its credentials.
- All four analyzers materialize the tip tree inside their networkless container using the
  bounded pack reader and the archive extractor's tree writer. Gitlinks and symbolic links
  are recorded as skips. No checkout runs and no LFS objects are downloaded.
- Gitleaks also reads the commits reachable from HEAD using a bare repository with fixed
  application configuration and the shallow boundaries inferred from the pack. Git uses no
  external diffs, text conversions or checkout filters. The archive and history passes share
  the finding and report limits. Either pass failing fails the scan.
- The secrets contract adds v3 for fetched packs. Historical occurrences include the full
  commit SHA. History suppression requires an exact commit, path, rule and line from the
  current tree's root `.gitleaksignore`. The worker groups matches by catalog rule and keyed
  secret hash. History-only findings are high severity, and absence from a later scan cannot
  automatically fix a credential previously observed in history.
- Scan results show the requested fetch depth. Older history, submodule contents and Git LFS
  objects remain outside the fetched coverage.
