"""Strict contract parser and normalizer for `sandbox_tools/deps.py` output (#93, ADR 0018)."""

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError

from attacksurf.domain.findings import MAX_LOCATION_LENGTH, Confidence, EvidenceKind, Severity
from attacksurf.domain.net import VulnIntelLookup
from attacksurf.domain.osv import OSV_ECOSYSTEMS, OSV_MAX_SNAPSHOT_AGE_DAYS
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import (
    MAX_ASSET_DETAILS_BYTES,
    MAX_EVIDENCE_BYTES,
    AssetObservation,
    AssetRef,
    RawEvidence,
    RawFinding,
    ScannerError,
    ScanOutput,
)
from attacksurf.domain.vulnintel import ProductVulnerability, normalize_cve_id
from attacksurf.scanners.vuln_matching import CVSS_CRITICAL, CVSS_HIGH, CVSS_MEDIUM

RULE_ID = "code.deps.vulnerable"
MAX_ANALYZER_STDOUT_BYTES = 1024 * 1024
MAX_PACKAGES = 1000
MAX_ADVISORIES_PER_PACKAGE = 100
MAX_EVIDENCE_ADVISORIES = 25
MAX_EVIDENCE_SOURCES = 20
MAX_MANIFEST_PATHS = 20
MAX_FRAMEWORKS = 20
MAX_SUMMARY_ADVISORIES = 3
MAX_SKIPPED_SAMPLE = 50
_EXIT_REJECTED = 3
_EXIT_ERROR = 4

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ECOSYSTEM_LITERAL = Literal[
    "PyPI", "npm", "Go", "Maven", "crates.io", "RubyGems", "Packagist", "NuGet"
]

_REJECTED_REASONS = frozenset(
    {
        "invalid_name",
        "unsafe_path",
        "depth_cap",
        "ratio_cap",
        "total_size_cap",
        "file_size_cap",
        "entry_count_cap",
        "duplicate_path",
        "write_failed",
        "encrypted_entry",
        "unsupported_method",
        "corrupt_archive",
        "header_mismatch",
        "unsupported_type",
        "unknown_format",
        "too_many_findings",
        "output_too_large",
    }
)
_ERROR_REASONS = frozenset(
    {"io_error", "tool_failed", "invalid_report", "osv_db_unavailable", "osv_db_stale"}
)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SkippedSampleEntry(_StrictModel):
    path: str = Field(min_length=1, max_length=256)
    reason: Literal["symlink", "hardlink", "device", "fifo", "unsupported_type", "gitlink"]


class ExtractionPayload(_StrictModel):
    format: Literal["zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "git_pack"]
    files: int = Field(ge=0)
    total_bytes: int = Field(ge=0)
    skipped: int = Field(ge=0)
    skipped_sample: tuple[SkippedSampleEntry, ...] = Field(max_length=MAX_SKIPPED_SAMPLE)


class OsvSnapshotPayload(_StrictModel):
    snapshot_id: str = Field(pattern=_SNAPSHOT_ID_RE.pattern)
    synced_at: datetime
    sha256: str = Field(pattern=_SHA256_RE.pattern)


class SourcePayload(_StrictModel):
    path: str = Field(min_length=1, max_length=512)
    ecosystem: _ECOSYSTEM_LITERAL
    kind: Literal["lockfile", "manifest"]


class AdvisoryPayload(_StrictModel):
    id: str = Field(min_length=1, max_length=128)
    aliases: tuple[str, ...] = Field(default=(), max_length=32)
    fixed_versions: tuple[str, ...] = Field(default=(), max_length=20)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = Field(default=None, max_length=160)
    summary: str = Field(default="", max_length=240)


class VulnerablePackagePayload(_StrictModel):
    ecosystem: _ECOSYSTEM_LITERAL
    name: str = Field(min_length=1, max_length=256)
    version: str = Field(min_length=1, max_length=128)
    source_path: str = Field(min_length=1, max_length=512)
    source_kind: Literal["lockfile", "manifest"]
    scope: Literal["runtime", "dev", "unknown"] = "unknown"
    direct: bool | None = None
    advisories: tuple[AdvisoryPayload, ...] = Field(
        min_length=1, max_length=MAX_ADVISORIES_PER_PACKAGE
    )


class DepsOkPayload(_StrictModel):
    version: Literal[1, 2]
    status: Literal["ok"]
    osv_snapshot: OsvSnapshotPayload
    extraction: ExtractionPayload
    sources: tuple[SourcePayload, ...] = Field(default=(), max_length=200)
    packages: tuple[VulnerablePackagePayload, ...] = Field(default=(), max_length=MAX_PACKAGES)
    frameworks: tuple[str, ...] = Field(default=(), max_length=20)


class DepsFailurePayload(_StrictModel):
    version: Literal[1, 2]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


@dataclass(frozen=True)
class _EnrichedAdvisory:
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


@dataclass
class _PackageGroup:
    ecosystem: str
    name: str
    version: str
    sources: dict[str, tuple[str, str, bool | None]] = field(default_factory=dict)
    advisories: dict[str, AdvisoryPayload] = field(default_factory=dict)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _raise_failure(parsed: Mapping[str, Any], exit_code: int | None) -> None:
    status = parsed.get("status")
    expected_code = (
        _EXIT_REJECTED if status == "rejected" else _EXIT_ERROR if status == "error" else None
    )
    if expected_code is None or exit_code != expected_code:
        raise ScannerError("Dependency analyzer returned an invalid result.")
    try:
        failure = DepsFailurePayload.model_validate(parsed)
    except ValidationError:
        raise ScannerError("Dependency analyzer returned an invalid result.") from None
    if status == "rejected" and failure.reason in _REJECTED_REASONS:
        raise ScannerError(f"Archive rejected by dependency scanner ({failure.reason}).")
    if status == "error" and failure.reason in _ERROR_REASONS:
        if failure.reason == "osv_db_stale":
            raise ScannerError("OSV vulnerability snapshot is older than 7 days.")
        if failure.reason == "osv_db_unavailable":
            raise ScannerError("OSV vulnerability snapshot is not available.")
        raise ScannerError(f"Dependency scan failed ({failure.reason}).")
    raise ScannerError("Dependency analyzer returned an invalid result.")


def _parse_contract(result: SandboxResult) -> DepsOkPayload:
    if result.timed_out:
        raise ScannerError("Dependency scan timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("Dependency analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Dependency analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Dependency analyzer returned an invalid result.")

    if parsed.get("status") == "ok" and result.exit_code == 0:
        try:
            return DepsOkPayload.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Dependency analyzer returned an invalid result.") from None
    _raise_failure(parsed, result.exit_code)
    raise AssertionError("unreachable")  # pragma: no cover


def _package_location(ecosystem: str, name: str, version: str) -> str:
    raw = f"{ecosystem}:{name}@{version}"
    if len(raw) <= MAX_LOCATION_LENGTH:
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    prefix = raw[: MAX_LOCATION_LENGTH - 18]
    return f"{prefix}…:{digest}"


def _cve_aliases_for(advisory: AdvisoryPayload) -> tuple[str, ...]:
    found: set[str] = set()
    if (cid := normalize_cve_id(advisory.id)) is not None:
        found.add(cid)
    for alias in advisory.aliases:
        if (cid := normalize_cve_id(alias)) is not None:
            found.add(cid)
    return tuple(sorted(found))


def _enrich_advisory(
    advisory: AdvisoryPayload, cve_meta: Mapping[str, ProductVulnerability]
) -> _EnrichedAdvisory:
    cve_aliases = _cve_aliases_for(advisory)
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
    return _EnrichedAdvisory(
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


def _severity_for_advisories(advisories: Sequence[_EnrichedAdvisory]) -> Severity:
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


def _sort_advisories(advisories: Sequence[_EnrichedAdvisory]) -> list[_EnrichedAdvisory]:
    return sorted(
        advisories,
        key=lambda a: (
            not a.in_kev,
            -(a.cvss if a.cvss is not None else -1.0),
            -(a.epss_score if a.epss_score is not None else -1.0),
            a.id,
        ),
    )


def _advisory_set_digest(advisories: Sequence[_EnrichedAdvisory]) -> str:
    """Stable SHA-256 over the matched advisories, independent of EPSS or snapshot date."""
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


def _serialize_advisory(advisory: _EnrichedAdvisory) -> dict[str, JsonValue]:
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


def _summarize_advisories(advisories: Sequence[_EnrichedAdvisory]) -> str:
    labels = [a.cve_aliases[0] if a.cve_aliases else a.id for a in advisories]
    unique = list(dict.fromkeys(labels))
    shown = unique[:MAX_SUMMARY_ADVISORIES]
    extra = len(unique) - len(shown)
    text = ", ".join(shown)
    return f"{text} (+{extra} more)" if extra > 0 else text


def _bounded_package_evidence(
    *,
    group: _PackageGroup,
    source_kind: str,
    scope: str,
    dev_only: bool | None,
    direct: bool | None,
    advisories: Sequence[_EnrichedAdvisory],
    snapshot: OsvSnapshotPayload,
) -> dict[str, JsonValue]:
    sorted_sources = sorted(group.sources.items(), key=lambda pair: pair[0])
    sources_list: list[JsonValue] = [
        {"path": path, "kind": kind, "scope": src_scope, "direct": src_direct}
        for path, (kind, src_scope, src_direct) in sorted_sources[:MAX_EVIDENCE_SOURCES]
    ]
    fixed_versions = sorted(dict.fromkeys(v for adv in advisories for v in adv.fixed_versions))[:20]
    serialized: list[JsonValue] = [
        _serialize_advisory(a) for a in advisories[:MAX_EVIDENCE_ADVISORIES]
    ]
    max_cvss = max((a.cvss for a in advisories if a.cvss is not None), default=None)
    max_epss = max((a.epss_score for a in advisories if a.epss_score is not None), default=None)
    kev_count = sum(1 for a in advisories if a.in_kev)
    data: dict[str, JsonValue] = {
        "ecosystem": group.ecosystem,
        "package": group.name,
        "version": group.version,
        "source_kind": source_kind,
        "scope": scope,
        "dev_only": dev_only,
        "direct": direct,
        "sources": sources_list,
        "sources_truncated": len(sorted_sources) > len(sources_list),
        "fixed_versions": list(fixed_versions),
        "max_cvss": max_cvss,
        "kev_count": kev_count,
        "max_epss": max_epss,
        "total_advisories": len(advisories),
        "advisories_truncated": len(advisories) > len(serialized),
        "vuln_set_sha256": _advisory_set_digest(advisories),
        "osv_snapshot": {
            "snapshot_id": snapshot.snapshot_id,
            "synced_at": snapshot.synced_at.astimezone(UTC).isoformat(),
            "sha256": snapshot.sha256,
        },
        "advisories": serialized,
    }
    while (
        serialized
        and len(json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8"))
        > MAX_EVIDENCE_BYTES
    ):
        serialized.pop()
        data["advisories_truncated"] = True
    return data


def _bounded_deps_details(ok: DepsOkPayload, *, vulnerable_packages: int) -> dict[str, JsonValue]:
    ecosystems = sorted(
        {s.ecosystem for s in ok.sources if s.ecosystem in OSV_ECOSYSTEMS}
        | {p.ecosystem for p in ok.packages if p.ecosystem in OSV_ECOSYSTEMS}
    )
    sample: list[JsonValue] = [
        {"path": entry.path, "reason": entry.reason} for entry in ok.extraction.skipped_sample
    ]
    frameworks: list[JsonValue] = [fw[:64] for fw in ok.frameworks[:MAX_FRAMEWORKS] if fw.strip()]
    manifest_paths: list[JsonValue] = []
    for src in ok.sources:
        if src.path not in manifest_paths:
            manifest_paths.append(src.path)
            if len(manifest_paths) >= MAX_MANIFEST_PATHS:
                break
    snapshot_meta: dict[str, JsonValue] = {
        "snapshot_id": ok.osv_snapshot.snapshot_id,
        "synced_at": ok.osv_snapshot.synced_at.astimezone(UTC).isoformat(),
        "sha256": ok.osv_snapshot.sha256,
    }
    truncated = False
    while True:
        details: dict[str, JsonValue] = {
            "osv_snapshot": snapshot_meta,
            "ecosystems": list(ecosystems),
            "frameworks": list(frameworks),
            "manifest_paths": list(manifest_paths),
            "sources_scanned": len(ok.sources),
            "vulnerable_packages": vulnerable_packages,
            "extraction": {
                "format": ok.extraction.format,
                "files": ok.extraction.files,
                "total_bytes": ok.extraction.total_bytes,
                "skipped": ok.extraction.skipped,
                "skipped_sample": sample,
                **({"skipped_sample_truncated": True} if truncated else {}),
            },
        }
        encoded = json.dumps({"deps_scan": details}, ensure_ascii=False, allow_nan=False).encode(
            "utf-8"
        )
        if len(encoded) <= MAX_ASSET_DETAILS_BYTES:
            return details
        if sample:
            sample.pop()
            truncated = True
            continue
        if manifest_paths:
            manifest_paths.pop()
            continue
        if frameworks:
            frameworks.pop()
            continue
        return details


def parse_deps_output(
    result: SandboxResult,
    *,
    target: AssetRef,
    vuln_intel: VulnIntelLookup,
    now: datetime | None = None,
) -> ScanOutput:
    """Validate wrapper output, enforce snapshot freshness, enrich KEV/EPSS, and emit findings."""
    ok = _parse_contract(result)

    synced_at = ok.osv_snapshot.synced_at
    if synced_at.tzinfo is None:
        raise ScannerError("Dependency analyzer returned an invalid result.")
    current_time = (now or datetime.now(UTC)).astimezone(UTC)
    if current_time - synced_at.astimezone(UTC) > timedelta(days=OSV_MAX_SNAPSHOT_AGE_DAYS):
        raise ScannerError("OSV vulnerability snapshot is older than 7 days.")

    groups: dict[tuple[str, str, str], _PackageGroup] = {}
    all_cve_ids: set[str] = set()
    for pkg in ok.packages:
        key = (pkg.ecosystem, pkg.name, pkg.version)
        group = groups.get(key)
        if group is None:
            group = _PackageGroup(ecosystem=pkg.ecosystem, name=pkg.name, version=pkg.version)
            groups[key] = group
        prev_src = group.sources.get(pkg.source_path)
        if prev_src is None:
            group.sources[pkg.source_path] = (pkg.source_kind, pkg.scope, pkg.direct)
        else:
            p_kind, p_scope, p_direct = prev_src
            merged_kind = "lockfile" if "lockfile" in (p_kind, pkg.source_kind) else "manifest"
            merged_scope = (
                "runtime"
                if "runtime" in (p_scope, pkg.scope)
                else ("dev" if "dev" in (p_scope, pkg.scope) else "unknown")
            )
            merged_direct = (
                True
                if (p_direct is True or pkg.direct is True)
                else (False if (p_direct is False or pkg.direct is False) else None)
            )
            group.sources[pkg.source_path] = (merged_kind, merged_scope, merged_direct)
        for adv in pkg.advisories:
            group.advisories.setdefault(adv.id, adv)
            all_cve_ids.update(_cve_aliases_for(adv))

    cve_meta = vuln_intel.lookup_cves(sorted(all_cve_ids)) if all_cve_ids else {}

    findings: list[RawFinding] = []
    for key in sorted(groups):
        group = groups[key]
        enriched = _sort_advisories(
            [_enrich_advisory(adv, cve_meta) for adv in group.advisories.values()]
        )
        source_kinds = {kind for kind, _, _ in group.sources.values()}
        source_kind = "lockfile" if "lockfile" in source_kinds else "manifest"
        confidence = Confidence.HIGH if source_kind == "lockfile" else Confidence.LOW

        scopes = {src_scope for _, src_scope, _ in group.sources.values()}
        if "runtime" in scopes:
            scope = "runtime"
            dev_only: bool | None = False
        elif scopes == {"dev"}:
            # Only a package that every source positively classifies as development is dev-only;
            # a source with unknown scope may still ship it at runtime.
            scope = "dev"
            dev_only = True
        else:
            scope = "unknown"
            dev_only = None

        direct_values = {src_direct for _, _, src_direct in group.sources.values()}
        direct: bool | None = (
            True if True in direct_values else (False if False in direct_values else None)
        )

        fixed_list = list(dict.fromkeys(v for adv in enriched for v in adv.fixed_versions))
        fixed_display = ", ".join(fixed_list[:3]) if fixed_list else "a patched release"
        evidence_data = _bounded_package_evidence(
            group=group,
            source_kind=source_kind,
            scope=scope,
            dev_only=dev_only,
            direct=direct,
            advisories=enriched,
            snapshot=ok.osv_snapshot,
        )
        findings.append(
            RawFinding(
                rule_id=RULE_ID,
                location=_package_location(group.ecosystem, group.name, group.version),
                severity=_severity_for_advisories(enriched),
                confidence=confidence,
                remediation_context={
                    "ecosystem": group.ecosystem,
                    "package": group.name,
                    "version": group.version,
                    "fixed_version": fixed_display,
                    "target": target.value,
                    "advisory_summary": _summarize_advisories(enriched),
                },
                evidence=(RawEvidence(kind=EvidenceKind.RAW, data=evidence_data),),
            )
        )

    observation = AssetObservation(
        asset=target,
        details={"deps_scan": _bounded_deps_details(ok, vulnerable_packages=len(findings))},
    )
    return ScanOutput(findings=tuple(findings), observations=(observation,))
