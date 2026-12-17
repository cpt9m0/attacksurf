"""Shared OSV advisory normalization, KEV/EPSS enrichment, and severity scoring (#93, #106)."""

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from attacksurf.domain.findings import MAX_LOCATION_LENGTH, Severity
from attacksurf.domain.osv import OSV_MAX_SNAPSHOT_AGE_DAYS
from attacksurf.domain.scanners import ScannerError
from attacksurf.domain.vulnintel import ProductVulnerability, normalize_cve_id
from attacksurf.scanners.vuln_matching import CVSS_CRITICAL, CVSS_HIGH, CVSS_MEDIUM

MAX_ADVISORIES_PER_PACKAGE = 100
MAX_EVIDENCE_ADVISORIES = 25
MAX_SUMMARY_ADVISORIES = 3

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class StrictContractModel(BaseModel):
    """Frozen pydantic base model forbidding unknown fields across sandbox contracts."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class OsvSnapshotPayload(StrictContractModel):
    """Metadata describing the offline OSV snapshot used for matching."""

    snapshot_id: str = Field(pattern=SNAPSHOT_ID_RE.pattern)
    synced_at: datetime
    sha256: str = Field(pattern=SHA256_RE.pattern)


class AdvisoryPayload(StrictContractModel):
    """One OSV advisory returned by an `osv-scanner`-backed sandbox analyzer."""

    id: str = Field(min_length=1, max_length=128)
    aliases: tuple[str, ...] = Field(default=(), max_length=32)
    fixed_versions: tuple[str, ...] = Field(default=(), max_length=20)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = Field(default=None, max_length=160)
    summary: str = Field(default="", max_length=240)


@dataclass(frozen=True)
class EnrichedAdvisory:
    """OSV advisory enriched with local NVD CVSS fallback, CISA KEV, and FIRST EPSS."""

    id: str
    cve_aliases: tuple[str, ...]
    fixed_versions: tuple[str, ...]
    cvss: float | None
    cvss_vector: str | None
    in_kev: bool
    kev_date_added: str | None
    epss_score: float | None
    epss_percentile: float | None
    summary: str


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """`json.loads(..., object_pairs_hook=...)` hook rejecting duplicate object keys."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def validate_snapshot_freshness(
    snapshot: OsvSnapshotPayload,
    *,
    now: datetime | None = None,
    error_message: str = "Analyzer returned an invalid result.",
) -> None:
    """Fail closed if snapshot timestamp lacks timezone or exceeds `OSV_MAX_SNAPSHOT_AGE_DAYS`."""
    if snapshot.synced_at.tzinfo is None:
        raise ScannerError(error_message)
    current_time = (now or datetime.now(UTC)).astimezone(UTC)
    if current_time - snapshot.synced_at.astimezone(UTC) > timedelta(
        days=OSV_MAX_SNAPSHOT_AGE_DAYS
    ):
        raise ScannerError("OSV vulnerability snapshot is older than 7 days.")


def package_location(ecosystem: str, name: str, version: str) -> str:
    """Canonical finding location `<ecosystem>:<name>@<version>`, bounded to DB column width."""
    raw = f"{ecosystem}:{name}@{version}"
    if len(raw) <= MAX_LOCATION_LENGTH:
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    prefix = raw[: MAX_LOCATION_LENGTH - 18]
    return f"{prefix}…:{digest}"


def cve_aliases_for(advisory: AdvisoryPayload) -> tuple[str, ...]:
    """Normalized, sorted CVE identifiers referenced by `advisory.id` or `advisory.aliases`."""
    found: set[str] = set()
    if (cid := normalize_cve_id(advisory.id)) is not None:
        found.add(cid)
    for alias in advisory.aliases:
        if (cid := normalize_cve_id(alias)) is not None:
            found.add(cid)
    return tuple(sorted(found))


def enrich_advisory(
    advisory: AdvisoryPayload, cve_meta: Mapping[str, ProductVulnerability]
) -> EnrichedAdvisory:
    """Combine OSV advisory fields with NVD CVSS fallback, KEV status, and peak EPSS."""
    cve_aliases = cve_aliases_for(advisory)
    matched = [cve_meta[cid] for cid in cve_aliases if cid in cve_meta]

    cvss = advisory.cvss_score
    cvss_vector = advisory.cvss_vector
    if cvss is None:
        scores = [v.max_cvss for v in matched if v.max_cvss is not None]
        if scores:
            cvss = max(scores)
    if cvss_vector is None:
        for v in matched:
            vec = v.cvss_v4_vector or v.cvss_v3_vector
            if vec:
                cvss_vector = vec
                break

    in_kev = any(v.in_kev for v in matched)
    kev_dates = sorted(
        v.kev_date_added.isoformat() for v in matched if v.in_kev and v.kev_date_added
    )
    kev_date_added = kev_dates[0] if kev_dates else None

    best_epss: ProductVulnerability | None = None
    for v in matched:
        if v.epss_score is not None and (
            best_epss is None or (best_epss.epss_score or -1.0) < v.epss_score
        ):
            best_epss = v
    epss_score = (
        round(best_epss.epss_score, 4)
        if best_epss is not None and best_epss.epss_score is not None
        else None
    )
    epss_percentile = (
        round(best_epss.epss_percentile, 4)
        if best_epss is not None and best_epss.epss_percentile is not None
        else None
    )
    return EnrichedAdvisory(
        id=advisory.id,
        cve_aliases=cve_aliases,
        fixed_versions=tuple(dict.fromkeys(advisory.fixed_versions)),
        cvss=round(cvss, 1) if cvss is not None else None,
        cvss_vector=cvss_vector,
        in_kev=in_kev,
        kev_date_added=kev_date_added,
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        summary=advisory.summary,
    )


def _bump_severity(severity: Severity) -> Severity:
    order = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    idx = order.index(severity) if severity in order else 0
    return order[min(idx + 1, len(order) - 1)]


def severity_for_advisories(advisories: Sequence[EnrichedAdvisory]) -> Severity:
    """Derive peak CVSS severity and bump one tier when any advisory is in CISA KEV."""
    max_cvss = max((a.cvss for a in advisories if a.cvss is not None), default=None)
    if max_cvss is not None and max_cvss >= CVSS_CRITICAL:
        severity = Severity.CRITICAL
    elif max_cvss is not None and max_cvss >= CVSS_HIGH:
        severity = Severity.HIGH
    elif max_cvss is not None and max_cvss >= CVSS_MEDIUM:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW
    if any(a.in_kev for a in advisories):
        return _bump_severity(severity)
    return severity


def sort_advisories(advisories: Sequence[EnrichedAdvisory]) -> list[EnrichedAdvisory]:
    """Order advisories with KEV first, then peak CVSS, peak EPSS, and advisory ID."""
    return sorted(
        advisories,
        key=lambda a: (
            not a.in_kev,
            -(a.cvss if a.cvss is not None else -1.0),
            -(a.epss_score if a.epss_score is not None else -1.0),
            a.id,
        ),
    )


def advisory_set_digest(advisories: Sequence[EnrichedAdvisory]) -> str:
    """Stable SHA-256 over matched advisories, independent of EPSS or snapshot date."""
    canonical = [
        {
            "id": a.id,
            "cve_aliases": list(a.cve_aliases),
            "fixed_versions": list(a.fixed_versions),
            "cvss": a.cvss,
            "in_kev": a.in_kev,
            "kev_date_added": a.kev_date_added,
        }
        for a in sorted(advisories, key=lambda item: item.id)
    ]
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def serialize_advisory(advisory: EnrichedAdvisory) -> dict[str, JsonValue]:
    """Serialize one enriched advisory into bounded JSON finding evidence."""
    return {
        "id": advisory.id,
        "cve_aliases": list(advisory.cve_aliases),
        "fixed_versions": list(advisory.fixed_versions),
        "cvss": advisory.cvss,
        "cvss_vector": advisory.cvss_vector,
        "in_kev": advisory.in_kev,
        "kev_date_added": advisory.kev_date_added,
        "epss_score": advisory.epss_score,
        "epss_percentile": advisory.epss_percentile,
        "summary": advisory.summary,
    }


def summarize_advisories(advisories: Sequence[EnrichedAdvisory]) -> str:
    """Format a compact advisory summary (`CVE-..., GHSA-... (+N more)`)."""
    labels = [a.cve_aliases[0] if a.cve_aliases else a.id for a in advisories]
    unique = list(dict.fromkeys(labels))
    shown = unique[:MAX_SUMMARY_ADVISORIES]
    extra = len(unique) - len(shown)
    text = ", ".join(shown)
    return f"{text} (+{extra} more)" if extra > 0 else text
