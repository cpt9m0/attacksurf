"""Strict contract parser and normalizer for `sandbox_tools/deps.py` output (#93, ADR 0018)."""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import Field, JsonValue, ValidationError

from attacksurf.domain.findings import Confidence, EvidenceKind
from attacksurf.domain.net import VulnIntelLookup
from attacksurf.domain.osv import OSV_ECOSYSTEMS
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
from attacksurf.scanners.osv_matching import (
    MAX_ADVISORIES_PER_PACKAGE,
    MAX_EVIDENCE_ADVISORIES,
    AdvisoryPayload,
    EnrichedAdvisory,
    OsvSnapshotPayload,
    StrictContractModel,
    advisory_set_digest,
    cve_aliases_for,
    enrich_advisory,
    package_location,
    reject_duplicate_keys,
    serialize_advisory,
    severity_for_advisories,
    sort_advisories,
    summarize_advisories,
    validate_snapshot_freshness,
)

RULE_ID = "code.deps.vulnerable"
MAX_ANALYZER_STDOUT_BYTES = 1024 * 1024
MAX_PACKAGES = 1000
MAX_EVIDENCE_SOURCES = 20
MAX_MANIFEST_PATHS = 20
MAX_FRAMEWORKS = 20
MAX_SKIPPED_SAMPLE = 50
_EXIT_REJECTED = 3
_EXIT_ERROR = 4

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


class SkippedSampleEntry(StrictContractModel):
    path: str = Field(min_length=1, max_length=256)
    reason: Literal["symlink", "hardlink", "device", "fifo", "unsupported_type", "gitlink"]


class ExtractionPayload(StrictContractModel):
    format: Literal["zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "git_pack"]
    files: int = Field(ge=0)
    total_bytes: int = Field(ge=0)
    skipped: int = Field(ge=0)
    skipped_sample: tuple[SkippedSampleEntry, ...] = Field(max_length=MAX_SKIPPED_SAMPLE)


class SourcePayload(StrictContractModel):
    path: str = Field(min_length=1, max_length=512)
    ecosystem: _ECOSYSTEM_LITERAL
    kind: Literal["lockfile", "manifest"]


class VulnerablePackagePayload(StrictContractModel):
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


class DepsOkPayload(StrictContractModel):
    version: Literal[1, 2]
    status: Literal["ok"]
    osv_snapshot: OsvSnapshotPayload
    extraction: ExtractionPayload
    sources: tuple[SourcePayload, ...] = Field(default=(), max_length=200)
    packages: tuple[VulnerablePackagePayload, ...] = Field(default=(), max_length=MAX_PACKAGES)
    frameworks: tuple[str, ...] = Field(default=(), max_length=20)


class DepsFailurePayload(StrictContractModel):
    version: Literal[1, 2]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


@dataclass
class _PackageGroup:
    ecosystem: str
    name: str
    version: str
    sources: dict[str, tuple[str, str, bool | None]] = field(default_factory=dict)
    advisories: dict[str, AdvisoryPayload] = field(default_factory=dict)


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
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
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


def _bounded_package_evidence(
    *,
    group: _PackageGroup,
    source_kind: str,
    scope: str,
    dev_only: bool | None,
    direct: bool | None,
    advisories: Sequence[EnrichedAdvisory],
    snapshot: OsvSnapshotPayload,
) -> dict[str, JsonValue]:
    sorted_sources = sorted(group.sources.items(), key=lambda pair: pair[0])
    sources_list: list[JsonValue] = [
        {"path": path, "kind": kind, "scope": src_scope, "direct": src_direct}
        for path, (kind, src_scope, src_direct) in sorted_sources[:MAX_EVIDENCE_SOURCES]
    ]
    fixed_versions = sorted(dict.fromkeys(v for adv in advisories for v in adv.fixed_versions))[:20]
    serialized: list[JsonValue] = [
        serialize_advisory(a) for a in advisories[:MAX_EVIDENCE_ADVISORIES]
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
        "vuln_set_sha256": advisory_set_digest(advisories),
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

    validate_snapshot_freshness(
        ok.osv_snapshot,
        now=now,
        error_message="Dependency analyzer returned an invalid result.",
    )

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
            all_cve_ids.update(cve_aliases_for(adv))

    cve_meta = vuln_intel.lookup_cves(sorted(all_cve_ids)) if all_cve_ids else {}

    findings: list[RawFinding] = []
    for key in sorted(groups):
        group = groups[key]
        enriched = sort_advisories(
            [enrich_advisory(adv, cve_meta) for adv in group.advisories.values()]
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
                location=package_location(group.ecosystem, group.name, group.version),
                severity=severity_for_advisories(enriched),
                confidence=confidence,
                remediation_context={
                    "ecosystem": group.ecosystem,
                    "package": group.name,
                    "version": group.version,
                    "fixed_version": fixed_display,
                    "target": target.value,
                    "advisory_summary": summarize_advisories(enriched),
                },
                evidence=(RawEvidence(kind=EvidenceKind.RAW, data=evidence_data),),
            )
        )

    observation = AssetObservation(
        asset=target,
        details={"deps_scan": _bounded_deps_details(ok, vulnerable_packages=len(findings))},
    )
    return ScanOutput(findings=tuple(findings), observations=(observation,))
