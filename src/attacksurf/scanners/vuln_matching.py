"""Shared CVE/KEV/EPSS matching, severity scoring, and evidence helpers (#74, #75, #104)."""

import hashlib
import json
from collections.abc import Sequence

from pydantic import JsonValue

from attacksurf.domain.findings import Severity
from attacksurf.domain.scanners import ScanContext, ScannerError
from attacksurf.domain.vulnintel import ProductVulnerability

MAX_EVIDENCE_CVES = 20
MAX_CVE_DESCRIPTION_EVIDENCE_CHARS = 240
MAX_SUMMARY_CVES = 3
CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0
CVSS_MEDIUM = 4.0


def _bump_severity(severity: Severity) -> Severity:
    order = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    idx = order.index(severity) if severity in order else 0
    return order[min(idx + 1, len(order) - 1)]


def severity_for_vulnerabilities(vulns: Sequence[ProductVulnerability]) -> Severity:
    """Derive severity from peak CVSS score, bumping one level when any CVE is in CISA KEV."""
    max_cvss = max((v.max_cvss for v in vulns if v.max_cvss is not None), default=None)
    if max_cvss is not None and max_cvss >= CVSS_CRITICAL:
        severity = Severity.CRITICAL
    elif max_cvss is not None and max_cvss >= CVSS_HIGH:
        severity = Severity.HIGH
    elif max_cvss is not None and max_cvss >= CVSS_MEDIUM:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW
    if any(v.in_kev for v in vulns):
        return _bump_severity(severity)
    return severity


def sort_vulnerabilities(vulns: Sequence[ProductVulnerability]) -> list[ProductVulnerability]:
    """Order matched vulnerabilities by KEV status, peak CVSS, EPSS score, and CVE ID."""
    return sorted(
        vulns,
        key=lambda v: (
            not v.in_kev,
            -(v.max_cvss if v.max_cvss is not None else -1.0),
            -(v.epss_score if v.epss_score is not None else -1.0),
            v.cve_id,
        ),
    )


def match_cpes(
    ctx: ScanContext, cpes: Sequence[tuple[str, str]], version: str
) -> list[ProductVulnerability]:
    """Match normalized `(vendor, product)` CPEs at `version` against runtime vuln intel."""
    runtime = ctx.runtime
    if runtime is None:
        raise ScannerError("Scanner runtime is not configured.")
    by_cve: dict[str, ProductVulnerability] = {}
    for vendor, product in cpes:
        for vuln in runtime.vuln_intel.match_product(vendor, product, version):
            by_cve.setdefault(vuln.cve_id, vuln)
    return sort_vulnerabilities(list(by_cve.values()))


def serialize_cve(vuln: ProductVulnerability) -> dict[str, JsonValue]:
    """Serialize one `ProductVulnerability` into bounded JSON finding evidence."""
    return {
        "cve_id": vuln.cve_id,
        "cvss": vuln.max_cvss,
        "in_kev": vuln.in_kev,
        "kev_date_added": vuln.kev_date_added.isoformat() if vuln.kev_date_added else None,
        "epss_score": round(vuln.epss_score, 4) if vuln.epss_score is not None else None,
        "epss_percentile": (
            round(vuln.epss_percentile, 4) if vuln.epss_percentile is not None else None
        ),
        "description": vuln.description[:MAX_CVE_DESCRIPTION_EVIDENCE_CHARS],
    }


def vuln_set_digest(vulns: Sequence[ProductVulnerability]) -> str:
    """SHA-256 over the full matched CVE set, independent of EPSS scores or descriptions."""
    canonical = [
        {
            "cve_id": v.cve_id,
            "cvss": v.max_cvss,
            "in_kev": v.in_kev,
            "kev_date_added": v.kev_date_added.isoformat() if v.kev_date_added else None,
        }
        for v in sorted(vulns, key=lambda item: item.cve_id)
    ]
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def summarize_cves(vulns: Sequence[ProductVulnerability]) -> str:
    """Format a compact CVE summary for remediation context (`CVE-..., CVE-... (+N more)`)."""
    top_ids = [v.cve_id for v in vulns[:MAX_SUMMARY_CVES]]
    extra_count = len(vulns) - len(top_ids)
    summary = ", ".join(top_ids)
    if extra_count > 0:
        return f"{summary} (+{extra_count} more)"
    return summary
