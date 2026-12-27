"""Findings: normalized scanner results, identified across scans by a fingerprint (pure Python)."""

import hashlib
import json
from enum import StrEnum
from uuid import UUID

FINGERPRINT_LENGTH = 64  # SHA-256 hex
MAX_LOCATION_LENGTH = 500
MAX_STATUS_COMMENT = 2_000
_FINGERPRINT_VERSION = "v1"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Higher is worse; lets SQL take `max()` over severities stored as text.
SEVERITY_RANK = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}
_SEVERITY_BY_RANK = {rank: severity for severity, rank in SEVERITY_RANK.items()}


def severity_from_rank(rank: int | None) -> Severity | None:
    """Inverse of `SEVERITY_RANK`; `None` (no findings) stays `None`."""
    return None if rank is None else _SEVERITY_BY_RANK[rank]


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class FindingStatus(StrEnum):
    OPEN = "open"
    FIXED = "fixed"
    REGRESSED = "regressed"  # a fixed finding that a later scan observed again
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class FindingError(ValueError):
    """Invalid finding operation, safe for the web layer to display."""


class InvalidFindingTransition(FindingError):
    """The requested status change is not one a user may make (ADR 0027 owns the rest)."""


class FindingNotFound(LookupError):
    """No such finding in this org (or another org's finding: never says which)."""


# Still a live issue for the tenant: counts as an open finding in views and may be fixed by a
# later scan. The suppressed states are the user's decision and are never auto-fixed.
ACTIVE_STATUSES = frozenset({FindingStatus.OPEN, FindingStatus.REGRESSED})
SUPPRESSED_STATUSES = frozenset({FindingStatus.ACCEPTED_RISK, FindingStatus.FALSE_POSITIVE})


class EvidenceKind(StrEnum):
    DNS_RECORD = "dns_record"
    HTTP_RESPONSE = "http_response"
    RAW = "raw"


def finding_materially_changed(
    severity: Severity,
    confidence: Confidence,
    digest: str | None,
    *,
    new_severity: Severity,
    new_confidence: Confidence,
    new_digest: str | None,
) -> bool:
    """Whether a newer observation differs from what the user suppressed (ADR 0027).

    `digest=None` is a row migrated from before evidence digests existed: its baseline is
    unknown, so the first observation only records the baseline and never reopens on its own.
    """
    if severity != new_severity or confidence != new_confidence:
        return True
    if digest is None or new_digest is None:
        return False
    return new_digest != digest


def finding_fingerprint(org_id: UUID, asset_id: UUID, rule_id: str, location: str = "") -> str:
    """Identity of "this issue on this asset", the same in every scan that observes it.

    `location` is a canonical string from the scanner that tells apart several issues of one
    rule on one asset (e.g. a DKIM selector); empty for asset-level issues. Never include
    anything that varies between scans (timestamps, TTLs, record order).
    """
    # A JSON array keeps the parts unambiguous ("a", "b|c" vs "a|b", "c"); the version prefix
    # lets the scheme change later without colliding with stored fingerprints.
    payload = json.dumps(
        [_FINGERPRINT_VERSION, str(org_id), str(asset_id), rule_id, location],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode()).hexdigest()
