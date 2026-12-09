# 0040. Durable GitHub push rescans

- Status: accepted, extends [0017](0017-repository-fetching.md) and
  [0039](0039-fetched-repository-analysis.md)
- Date: 2026-12-09

## Context

GitHub can redeliver an event, and several pushes may arrive while the current revision is being
scanned. An acknowledged push must survive web, worker and broker restarts.

## Decision

- Verify the raw body signature before routing by GitHub installation ID. Keep a tenant-scoped
  receipt keyed by delivery ID for the lifetime of the tenant. Commit the receipt with its
  effect. Repository ID and canonical path must match an active imported asset.
- Store one pending default-branch request per repository with a 60-second quiet period. The
  minute Beat tick checks installation access, active scans and the organization scan quota.
  Keep a follow-up pending while a scan is active. Repository removal clears pending work.
- Record the scan, fetch job and job awaiting publication together. A subsequent tick retries an
  interrupted publication with the same job ID. The pending row can also carry a later push.
- Use a token scoped to the immutable GitHub repository ID with `contents: read` over the existing
  pinned smart-HTTP transport. Record the advertised SHA actually fetched and check installation
  proof at fetch completion and before each analyzer starts.

## Consequences

A quiet, eligible repository normally queues within 60–120 seconds. Multiple pushes can share
a scan of the latest tip. Delivery receipts persist across deployments and are deleted with
their tenant. An ambiguous broker response can redeliver the same fetch job.
