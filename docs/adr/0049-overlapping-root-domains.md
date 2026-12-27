# 0049. Overlapping root domains: most-specific active root ownership

- Status: accepted
- Date: 2026-12-25

## Context
Since #13, an org may register either a registrable domain (`example.com`) or a delegated
subdomain (`eng.example.com`) as a scan root. Without an explicit overlap rule, scanning
`example.com` recorded `eng.example.com` as an `AssetType.SUBDOMAIN` row beside the
`AssetType.DOMAIN` root with the same hostname (different `type`, so `(org_id, type, value)` did
not collide). Every name under `eng.example.com` and its findings could then exist twice, once
per tree.

Issue #117 presented three options: reject nested roots, allow them and skip nested names during
discovery, or let the more-specific root adopt overlapping assets. Rejecting nested roots breaks
delegated-subdomain workflows where different teams own `eng.example.com` and `example.com`;
skipping alone leaves duplicate rows whenever `example.com` was added and scanned first.

## Decision
- **Allow overlapping root domains with most-specific active root ownership.** Every active
  `AssetType.DOMAIN` root keeps `parent_id = NULL` (no schema migration, preserving all scan,
  schedule, verification, and archiving invariants in ADRs 0014, 0021, 0025, and 0027). The
  closest active enclosing root and direct nested roots are derived from the org's active
  `DOMAIN` roots via pure hostname-suffix helpers in `domain/assets.py`.
- **Promote or merge and adopt on root add/restore (`services/assets.py`).**
  - Adding `eng.example.com` promotes an existing `(SUBDOMAIN, eng.example.com)` row in-place
    to `(DOMAIN, eng.example.com)` (`source=user`, `parent_id=None`, `is_active=True`), keeping
    its UUID so findings, fingerprints, evidence, observations, tags, details, jobs, and
    non-`SUBDOMAIN_OF` relations remain intact, and removing outgoing `SUBDOMAIN_OF` edges.
  - If an archived `(DOMAIN, eng.example.com)` and a rediscovered `(SUBDOMAIN, eng.example.com)`
    both exist when restoring `eng.example.com`, the subdomain is merged into the restored root
    (tags/details, relations, findings with fingerprint recomputation, collision merging, and
    reopening suppressed findings on material change per ADR 0027, plus jobs) and deleted.
  - Discovered and user-added `SUBDOMAIN` and `URL` assets whose most-specific active root is
    now the added/restored root are re-parented to it (without stealing from an even more
    specific active root such as `dev.eng.example.com`, and preserving inactive status), and
    their `SUBDOMAIN_OF` edge is rewritten.
- **Filter nested roots and reclaim archived-root children on persistence
  (`services/scan_results.py`, `services/scanner_jobs.py`).**
  - Scans of a broader root drop discovered `SUBDOMAIN` and `URL` refs covered by any active
    nested root after reference validation and before the `discovered_limit` cap, so delegated
    names never consume the enclosing root's budget and their relations, observations, wildcard
    markers, and findings are skipped.
  - Surviving discovered `SUBDOMAIN`/`URL` refs whose existing row still points at an archived
    root are reclaimed back to the active scanning root, so archiving `eng.example.com` and
    rescanning `example.com` hands children back cleanly. Static-reference publication applies
    the same reclamation onto each reference's selected active enclosing domain.
  - If a check job's input asset was adopted, promoted, or merged into a restored root while the
    check ran (`job.asset_id != asset_id` or `parent_id != scan.root_asset_id`), `run_check` /
    persistence skips the job cleanly (`AssetReassigned`) so `diff_scan` never mistakes the
    skipped check for a fixed finding.
- **Independent ownership proofs and static references.** Nested roots keep their own DNS TXT
  proofs (ADR 0014). `_covering_root_domain` and `services/static_references.py` select the
  most-specific active root first, so an active unverified nested root shadows a verified
  enclosing root instead of attaching URLs or static references to the broader tree.
- **Lock ordering.** `add_root_domain` takes a per-org `pg_advisory_xact_lock` (matching
  `pg_advisory_xact_lock_shared` in `add_url_asset`) before reading or locking rows, so
  concurrent overlapping root registrations serialize even before root rows exist and never
  adopt descendants from a stale `active_roots` snapshot (without touching `Org` row locks,
  keeping `start_scan`'s `Asset -> Org` order intact). It then locks any existing root row for
  the target name plus active enclosing `DOMAIN` roots in `Asset.id` order (`FOR UPDATE`).
  When restoring an archived root with a rediscovered subdomain to merge, it first locks
  affected `Scan` rows (`Scan.id` order) and `Job` rows (`Job.id` order) before locking root
  `Asset` rows and the subdomain, retrying if a new job appears before the subdomain lock is
  held. This preserves the global `Scan -> Job -> Asset` lock order of `run_check` and
  `archive_root_domain` so concurrent adds, restores, archives, and persists serialize without
  deadlock cycles. Archived-root reclamation runs atomically inside `record_assets`'s
  `ON CONFLICT DO UPDATE` (`reclaim_archived_parent=True`) in strict global `(type, value)`
  order rather than pre-locking an archived subset per batch.
- **UI and API visibility.** `AssetRow` exposes additive `enclosing_root_id` /
  `enclosing_root_value` and `AssetDetail` exposes `nested_roots`. The asset list labels nested
  roots `Root · inside <enclosing>`, the detail page shows `Inside root` and `Nested roots`
  links, and adding a nested root flashes the enclosing relationship.

## Consequences
- No database migration is required; existing duplicate rows created before this change are
  reconciled when the nested root is re-added.
- Names and findings under an active nested root exist once and are scanned once under that root,
  regardless of registration order or nesting depth.
- Archiving an enclosing root leaves nested roots and their children active; archiving a nested
  root lets subsequent scans of the enclosing root reclaim its discovered children.
- User-added URLs under an active unverified nested root stay unverified until that nested root
  completes DNS TXT verification, even if the enclosing root is already verified.
- Check jobs already in flight across an adoption boundary are skipped cleanly instead of
  failing or falsely auto-fixing findings.
