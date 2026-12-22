"""Native binary third-party component models and CVE matching (#104)."""

import json
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from attacksurf.domain.findings import Confidence, EvidenceKind
from attacksurf.domain.scanners import (
    MAX_EVIDENCE_BYTES,
    AssetRef,
    RawEvidence,
    RawFinding,
    ScanContext,
)
from attacksurf.domain.vulnintel import ProductVulnerability, is_valid_version
from attacksurf.scanners.vuln_matching import (
    MAX_EVIDENCE_CVES,
    match_cpes,
    serialize_cve,
    severity_for_vulnerabilities,
    sort_vulnerabilities,
    summarize_cves,
    vuln_set_digest,
)


class DetectedComponent(BaseModel):
    """One third-party component reported by the sandboxed binary analyzer."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=64)
    version: str | None = Field(default=None, min_length=1, max_length=64)
    source: Literal["framework_plist", "embedded_string", "soname", "import"]
    evidence: str = Field(min_length=1, max_length=128)


# Canonical sandbox slug -> NVD CPE `(vendor, product)` pairs checked against #74 vuln intel.
BINARY_COMPONENT_CPES: Mapping[str, tuple[tuple[str, str], ...]] = MappingProxyType(
    {
        "openssl": (("openssl", "openssl"),),
        "zlib": (("zlib", "zlib"), ("gnu", "zlib")),
        "curl": (("haxx", "curl"), ("haxx", "libcurl")),
        "sqlite": (("sqlite", "sqlite"),),
        "libpng": (("libpng", "libpng"),),
        "busybox": (("busybox", "busybox"),),
        "libxml2": (("xmlsoft", "libxml2"),),
        "expat": (("libexpat_project", "libexpat"),),
        "libssh2": (("libssh2", "libssh2"),),
        "libssh": (("libssh", "libssh"),),
        "bzip2": (("bzip", "bzip2"),),
        "xz": (("tukaani", "xz"),),
        "zstd": (("facebook", "zstandard"),),
        "libjpeg_turbo": (("libjpeg-turbo", "libjpeg-turbo"),),
        "libtiff": (("libtiff", "libtiff"),),
        "pcre2": (("pcre", "pcre2"),),
        "nghttp2": (("nghttp2", "nghttp2"),),
        "mbedtls": (("arm", "mbed_tls"), ("trustedfirmware", "mbed_tls")),
        "wolfssl": (("wolfssl", "wolfssl"),),
        "freetype": (("freetype", "freetype"),),
        "lua": (("lua", "lua"),),
        "libarchive": (("libarchive", "libarchive"),),
        "gnutls": (("gnu", "gnutls"),),
        "c_ares": (("c-ares_project", "c-ares"), ("c-ares", "c-ares")),
        "libwebp": (("webmproject", "libwebp"),),
        "dropbear": (("dropbear_ssh_project", "dropbear_ssh"),),
        "openssh": (("openbsd", "openssh"),),
        "glibc": (("gnu", "glibc"),),
        "musl": (("musl-libc", "musl"),),
    }
)


def _source_confidence(source: str) -> Confidence:
    return Confidence.MEDIUM if source in {"embedded_string", "framework_plist"} else Confidence.LOW


def _bounded_component_evidence(
    *,
    display_name: str,
    versions: list[str],
    sources: list[str],
    evidences: list[str],
    cpes: Sequence[tuple[str, str]],
    vulns: Sequence[ProductVulnerability],
) -> dict[str, JsonValue]:
    serialized = [serialize_cve(v) for v in vulns[:MAX_EVIDENCE_CVES]]
    max_cvss = max((v.max_cvss for v in vulns if v.max_cvss is not None), default=None)
    kev_count = sum(1 for v in vulns if v.in_kev)
    data: dict[str, JsonValue] = {
        "product": display_name,
        "version": ", ".join(versions),
        "versions": list(versions),
        "sources": list(sources),
        "evidences": list(evidences),
        "cpe_targets": [f"{vendor}:{product}" for vendor, product in cpes],
        "max_cvss": max_cvss,
        "kev_count": kev_count,
        "total_cves": len(vulns),
        "cves_truncated": len(vulns) > len(serialized),
        "vuln_set_sha256": vuln_set_digest(vulns),
        "cves": serialized,  # type: ignore[dict-item]
    }
    while (
        serialized
        and len(json.dumps(data, ensure_ascii=False, allow_nan=False).encode()) > MAX_EVIDENCE_BYTES
    ):
        serialized.pop()
        data["cves_truncated"] = True
    return data


def match_binary_components(
    ctx: ScanContext,
    asset: AssetRef,
    components: Sequence[DetectedComponent],
) -> list[RawFinding]:
    """Match versioned native binary components against #74 vuln intel."""
    grouped: dict[
        str,
        tuple[
            list[DetectedComponent],
            dict[str, ProductVulnerability],
            tuple[tuple[str, str], ...],
        ],
    ] = {}
    for comp in components:
        if comp.version is None or not is_valid_version(comp.version):
            continue
        cpes = BINARY_COMPONENT_CPES.get(comp.name)
        if not cpes:
            continue
        vulns = match_cpes(ctx, cpes, comp.version)
        if not vulns:
            continue
        entry = grouped.get(comp.name)
        if entry is None:
            grouped[comp.name] = ([comp], {v.cve_id: v for v in vulns}, cpes)
        else:
            comps, merged_vulns, _ = entry
            comps.append(comp)
            for v in vulns:
                merged_vulns.setdefault(v.cve_id, v)

    findings: list[RawFinding] = []
    for name in sorted(grouped):
        comps, merged_vulns, cpes = grouped[name]
        ordered_comps = sorted(
            comps,
            key=lambda c: (
                c.source not in {"embedded_string", "framework_plist"},
                c.source,
                str(c.version),
                c.evidence,
            ),
        )
        ordered_vulns = sort_vulnerabilities(list(merged_vulns.values()))
        versions = list(dict.fromkeys(str(c.version) for c in ordered_comps))
        sources = list(dict.fromkeys(c.source for c in ordered_comps))
        evidences = list(dict.fromkeys(c.evidence for c in ordered_comps))
        confidence = (
            Confidence.MEDIUM
            if any(c.source in {"embedded_string", "framework_plist"} for c in ordered_comps)
            else _source_confidence(ordered_comps[0].source)
        )
        evidence_data = _bounded_component_evidence(
            display_name=ordered_comps[0].display_name,
            versions=versions,
            sources=sources,
            evidences=evidences,
            cpes=cpes,
            vulns=ordered_vulns,
        )
        findings.append(
            RawFinding(
                rule_id="binary.components.known_vulnerable",
                location=name,
                severity=severity_for_vulnerabilities(ordered_vulns),
                confidence=confidence,
                remediation_context={
                    "product": ordered_comps[0].display_name,
                    "version": ", ".join(versions),
                    "target": asset.value,
                    "cve_summary": summarize_cves(ordered_vulns),
                },
                evidence=(RawEvidence(kind=EvidenceKind.RAW, data=evidence_data),),
            )
        )
    return findings
