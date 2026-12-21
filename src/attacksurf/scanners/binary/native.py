"""Native executable metadata and exploit-mitigation scanner (`binary.native`, #102)."""

import json
from collections.abc import Mapping
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, model_validator

from attacksurf.domain.assets import AssetType
from attacksurf.domain.findings import Confidence, EvidenceKind
from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import (
    MAX_ASSET_DETAILS_BYTES,
    MAX_EVIDENCE_BYTES,
    AssetObservation,
    AssetRef,
    RawEvidence,
    RawFinding,
    ScanContext,
    ScannerError,
    ScannerGrant,
    ScanOutput,
)
from attacksurf.scanners.binary.components import DetectedComponent, match_binary_components
from attacksurf.scanners.registry import register_scanner

ANALYZER_NAME = "binary-native"
MAX_ANALYZER_STDOUT_BYTES = 1024 * 1024
MAX_RPATH_CONTEXT_ITEMS = 10
_EXIT_REJECTED = 3
_EXIT_ERROR = 4
_BITS_64 = 64
_MAX_MACHO_FAT_SLICES = 16
_REJECTED_REASONS = frozenset(
    {
        "unsupported_format",
        "corrupt_binary",
        "too_many_slices",
        "output_too_large",
        "input_too_large",
        "ratio_cap",
    }
)
_ERROR_REASONS = frozenset({"io_error", "parse_error"})


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _ElfHardening(_StrictModel):
    pie: bool | None = None
    nx: bool
    relro: Literal["full", "partial", "none"] | None = None
    stack_canary: bool | None = None
    fortify: bool | None = None
    rpath: tuple[str, ...] = ()
    runpath: tuple[str, ...] = ()
    unsafe_rpath: tuple[str, ...] = ()


class _PeHardening(_StrictModel):
    dynamic_base: bool
    high_entropy_va: bool | None = None
    nx_compat: bool
    cfg: bool
    signed: bool


class _MachoHardening(_StrictModel):
    pie: bool | None = None
    signed: bool
    hardened_runtime: bool
    get_task_allow: bool
    crypt_id: int = Field(default=0, ge=0, le=255)


class _SliceReport(_StrictModel):
    index: int = Field(ge=0, le=63)
    format: Literal["elf", "pe", "macho"]
    arch: str = Field(min_length=1, max_length=64)
    bitness: Literal[32, 64]
    endianness: Literal["little", "big"]
    file_type: str = Field(min_length=1, max_length=64)
    abi: str | None = Field(default=None, min_length=1, max_length=64)
    path: str | None = Field(default=None, min_length=1, max_length=256)
    soname: str | None = Field(default=None, max_length=256)
    libraries: tuple[str, ...] = Field(default=(), max_length=200)
    libraries_truncated: bool = False
    stripped: bool
    signed: bool
    hardening: dict[str, JsonValue]


class _NativeOk(_StrictModel):
    version: Literal[1]
    status: Literal["ok"]
    format: Literal["elf", "pe", "macho", "macho_fat", "apk", "ipa"]
    slices: tuple[_SliceReport, ...] = Field(max_length=64)
    components: tuple[DetectedComponent, ...] = Field(default=(), max_length=100)

    @model_validator(mode="after")
    def validate_format_slices(self) -> Self:
        if self.format == "ipa":
            if any(
                sl.format != "macho" or sl.path is None or sl.abi is not None for sl in self.slices
            ):
                raise ValueError("ipa slices must be macho with path and without abi")
            return self
        if self.format == "apk":
            if any(sl.format != "elf" or sl.abi is None or sl.path is None for sl in self.slices):
                raise ValueError("apk slices must be elf with abi and path")
            return self
        if self.format == "macho_fat":
            if (
                not self.slices
                or len(self.slices) > _MAX_MACHO_FAT_SLICES
                or any(sl.format != "macho" for sl in self.slices)
            ):
                raise ValueError("macho_fat must contain 1..16 macho slices")
            return self
        if (
            len(self.slices) != 1
            or self.slices[0].format != self.format
            or self.slices[0].abi is not None
            or self.slices[0].path is not None
        ):
            raise ValueError("native format must contain exactly one matching slice")
        return self


class _NativeFailure(_StrictModel):
    version: Literal[1]
    status: Literal["rejected", "error"]
    reason: str = Field(min_length=1, max_length=64)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse_analyzer_output(result: SandboxResult) -> _NativeOk:
    if result.timed_out:
        raise ScannerError("Binary analysis timed out.")
    if result.output_exceeded or len(result.stdout) > MAX_ANALYZER_STDOUT_BYTES:
        raise ScannerError("Binary analyzer output exceeded the size limit.")
    try:
        parsed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ScannerError("Binary analyzer returned an invalid result.") from None
    if not isinstance(parsed, Mapping):
        raise ScannerError("Binary analyzer returned an invalid result.")

    status = parsed.get("status")
    if status == "ok" and result.exit_code == 0:
        try:
            return _NativeOk.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Binary analyzer returned an invalid result.") from None
    if status == "rejected" and result.exit_code == _EXIT_REJECTED:
        try:
            failure = _NativeFailure.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Binary analyzer returned an invalid result.") from None
        if failure.reason in _REJECTED_REASONS:
            raise ScannerError(f"Binary rejected by analyzer ({failure.reason}).")
    if status == "error" and result.exit_code == _EXIT_ERROR:
        try:
            failure = _NativeFailure.model_validate(parsed)
        except ValidationError:
            raise ScannerError("Binary analyzer returned an invalid result.") from None
        if failure.reason in _ERROR_REASONS:
            raise ScannerError(f"Binary analysis failed ({failure.reason}).")
    raise ScannerError("Binary analyzer returned an invalid result.")


def _slice_location(
    top_format: str,
    sl: _SliceReport,
    path_counts: Mapping[str, int],
    path_arch_counts: Mapping[tuple[str, str], int],
) -> str:
    if top_format == "apk" and sl.path is not None:
        return sl.path
    if top_format == "ipa" and sl.path is not None:
        if path_arch_counts.get((sl.path, sl.arch), 1) > 1:
            return f"{sl.path}:{sl.index}:{sl.arch}"
        if path_counts.get(sl.path, 1) > 1:
            return f"{sl.path}:{sl.arch}"
        return sl.path
    if top_format == "macho_fat":
        return f"slice:{sl.index}:{sl.arch}"
    return ""


def _base_evidence(sl: _SliceReport) -> dict[str, JsonValue]:
    base: dict[str, JsonValue] = {
        "slice_index": sl.index,
        "format": sl.format,
        "arch": sl.arch,
        "bitness": sl.bitness,
        "file_type": sl.file_type,
    }
    if sl.abi is not None:
        base["abi"] = sl.abi
    if sl.path is not None:
        base["path"] = sl.path
    return base


def _encoded_size(payload: Mapping[str, JsonValue]) -> int:
    return len(json.dumps(payload, ensure_ascii=False, allow_nan=False).encode())


def _bounded_rpath_evidence(sl: _SliceReport, h: _ElfHardening) -> dict[str, JsonValue]:
    base = _base_evidence(sl)
    full: dict[str, JsonValue] = {
        "unsafe_rpath": list(h.unsafe_rpath),
        "rpath": list(h.rpath),
        "runpath": list(h.runpath),
    }
    if _encoded_size({**base, **full}) <= MAX_EVIDENCE_BYTES:
        return full

    kept_unsafe: list[JsonValue] = []
    kept_rpath: list[JsonValue] = []
    kept_runpath: list[JsonValue] = []
    extra: dict[str, JsonValue] = {
        "unsafe_rpath": kept_unsafe,
        "rpath": kept_rpath,
        "runpath": kept_runpath,
        "truncated": True,
    }
    used = _encoded_size({**base, **extra})
    for source, target in (
        (h.unsafe_rpath, kept_unsafe),
        (h.rpath, kept_rpath),
        (h.runpath, kept_runpath),
    ):
        for item in source:
            item_bytes = len(json.dumps(item, ensure_ascii=False, allow_nan=False).encode()) + (
                2 if target else 0
            )
            if used + item_bytes > MAX_EVIDENCE_BYTES:
                break
            target.append(item)
            used += item_bytes
    for target in (kept_runpath, kept_rpath, kept_unsafe):
        while target and _encoded_size({**base, **extra}) > MAX_EVIDENCE_BYTES:
            target.pop()
    return extra


def _finding(
    *,
    rule_id: str,
    location: str,
    target_value: str,
    sl: _SliceReport,
    extra_evidence: Mapping[str, JsonValue],
    extra_context: Mapping[str, str] | None = None,
) -> RawFinding:
    context = {"target": target_value, **(extra_context or {})}
    return RawFinding(
        rule_id=rule_id,
        location=location,
        confidence=Confidence.HIGH,
        remediation_context=context,
        evidence=(
            RawEvidence(
                kind=EvidenceKind.RAW,
                data={**_base_evidence(sl), **extra_evidence},
            ),
        ),
    )


def _check_elf(findings: list[RawFinding], sl: _SliceReport, loc: str, target: str) -> None:
    try:
        h = _ElfHardening.model_validate(sl.hardening)
    except ValidationError:
        raise ScannerError("Binary analyzer returned an invalid result.") from None
    is_relocatable = sl.file_type == "relocatable"
    if sl.file_type == "executable" and h.pie is False:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_pie",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"pie": False},
            )
        )
    if sl.file_type in {"executable", "shared_library"} and h.nx is False:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_nx",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"nx": False},
            )
        )
    if not is_relocatable and h.relro == "none":
        findings.append(
            _finding(
                rule_id="binary.hardening.no_relro",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"relro": "none"},
            )
        )
    elif not is_relocatable and h.relro == "partial":
        findings.append(
            _finding(
                rule_id="binary.hardening.partial_relro",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"relro": "partial"},
            )
        )
    if not is_relocatable and h.stack_canary is False:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_stack_canary",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"stack_canary": False},
            )
        )
    if not is_relocatable and h.fortify is False:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_fortify",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"fortify": False},
            )
        )
    if h.unsafe_rpath:
        paths_preview = ", ".join(h.unsafe_rpath[:MAX_RPATH_CONTEXT_ITEMS])
        findings.append(
            _finding(
                rule_id="binary.hardening.unsafe_rpath",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence=_bounded_rpath_evidence(sl, h),
                extra_context={"paths": paths_preview},
            )
        )


def _check_pe(findings: list[RawFinding], sl: _SliceReport, loc: str, target: str) -> None:
    try:
        h = _PeHardening.model_validate(sl.hardening)
    except ValidationError:
        raise ScannerError("Binary analyzer returned an invalid result.") from None
    if not h.dynamic_base:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_dynamic_base",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"dynamic_base": False},
            )
        )
    if sl.bitness == _BITS_64 and h.high_entropy_va is False:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_high_entropy_va",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"high_entropy_va": False},
            )
        )
    if not h.nx_compat:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_nx",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"nx_compat": False},
            )
        )
    if not h.cfg:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_cfg",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"cfg": False},
            )
        )
    if not h.signed:
        findings.append(
            _finding(
                rule_id="binary.hardening.unsigned",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"signed": False},
            )
        )


def _check_macho(
    findings: list[RawFinding],
    sl: _SliceReport,
    loc: str,
    target: str,
    *,
    is_ipa: bool = False,
) -> None:
    try:
        h = _MachoHardening.model_validate(sl.hardening)
    except ValidationError:
        raise ScannerError("Binary analyzer returned an invalid result.") from None
    if sl.file_type == "executable" and h.pie is False:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_pie",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"pie": False},
            )
        )
    if not h.signed:
        findings.append(
            _finding(
                rule_id="binary.hardening.unsigned",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"signed": False},
            )
        )
    if is_ipa:
        # macOS-only CS_RUNTIME does not apply to iOS; binary.ios.get_task_allow owns debuggable.
        return
    if not h.hardened_runtime:
        findings.append(
            _finding(
                rule_id="binary.hardening.no_hardened_runtime",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"hardened_runtime": False, "signed": h.signed},
            )
        )
    if h.get_task_allow:
        findings.append(
            _finding(
                rule_id="binary.hardening.get_task_allow",
                location=loc,
                target_value=target,
                sl=sl,
                extra_evidence={"get_task_allow": True},
            )
        )


def _component_details(components: tuple[DetectedComponent, ...]) -> list[dict[str, JsonValue]]:
    return [
        {
            "name": comp.display_name,
            "version": comp.version,
            "evidence": comp.evidence,
            "source": comp.source,
        }
        for comp in components
    ]


def _trim_slice_hardening(slices: list[dict[str, JsonValue]]) -> None:
    for sl in slices:
        hardening = sl.get("hardening")
        if isinstance(hardening, dict):
            for key in ("rpath", "runpath", "unsafe_rpath"):
                val = hardening.get(key)
                if isinstance(val, list) and val:
                    hardening[key] = val[:5]


def _dump_slice(sl: _SliceReport) -> dict[str, JsonValue]:
    dumped: dict[str, JsonValue] = sl.model_dump(mode="json")
    if dumped.get("abi") is None:
        dumped.pop("abi", None)
    if dumped.get("path") is None:
        dumped.pop("path", None)
    return dumped


def _build_details(output: _NativeOk) -> dict[str, JsonValue]:
    slices: list[dict[str, JsonValue]] = [_dump_slice(sl) for sl in output.slices]
    binary_details: dict[str, JsonValue] = {"format": output.format, "slices": slices}  # type: ignore[dict-item]
    components = _component_details(output.components)
    observation_details: dict[str, JsonValue] = {
        "binary": binary_details,
        "components": components,  # type: ignore[dict-item]
    }

    def encoded_len() -> int:
        return len(json.dumps(observation_details, ensure_ascii=False, allow_nan=False).encode())

    if encoded_len() <= MAX_ASSET_DETAILS_BYTES:
        return observation_details

    while encoded_len() > MAX_ASSET_DETAILS_BYTES:
        largest = max(
            (sl for sl in slices if sl["libraries"]),
            key=lambda sl: len(sl["libraries"]),  # type: ignore[arg-type]
            default=None,
        )
        if largest is None:
            break
        libs = largest["libraries"]
        if isinstance(libs, list):
            largest["libraries"] = libs[: len(libs) // 2]
            largest["libraries_truncated"] = True

    if encoded_len() > MAX_ASSET_DETAILS_BYTES:
        _trim_slice_hardening(slices)

    while components and encoded_len() > MAX_ASSET_DETAILS_BYTES:
        components.pop()
        binary_details["components_truncated"] = True

    if encoded_len() > MAX_ASSET_DETAILS_BYTES:
        binary_details["slices"] = []
        binary_details["truncated"] = True
        components.clear()
    return observation_details


@register_scanner
class BinaryNative:
    """Parse ELF, PE, and Mach-O metadata and exploit mitigations via LIEF in the sandbox."""

    name = "binary.native"
    asset_types = frozenset({AssetType.BINARY})
    queue = "analysis"
    requires_verification = False
    timeout_seconds = 180.0
    grant = ScannerGrant(sandbox_analyzers=frozenset({ANALYZER_NAME}))

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        if ctx.runtime is None or ctx.artifact_id is None:
            raise ScannerError("Binary sandbox runtime or artifact is not configured.")
        result = ctx.runtime.sandbox.run(ANALYZER_NAME, ctx.artifact_id)
        output = _parse_analyzer_output(result)

        findings: list[RawFinding] = []
        path_counts: dict[str, int] = {}
        path_arch_counts: dict[tuple[str, str], int] = {}
        for sl in output.slices:
            if sl.path is not None:
                path_counts[sl.path] = path_counts.get(sl.path, 0) + 1
                key = (sl.path, sl.arch)
                path_arch_counts[key] = path_arch_counts.get(key, 0) + 1
        for sl in output.slices:
            loc = _slice_location(output.format, sl, path_counts, path_arch_counts)
            if sl.format == "elf":
                _check_elf(findings, sl, loc, asset.value)
            elif sl.format == "pe":
                _check_pe(findings, sl, loc, asset.value)
            else:
                _check_macho(findings, sl, loc, asset.value, is_ipa=output.format == "ipa")
        findings.extend(match_binary_components(ctx, asset, output.components))

        observation = AssetObservation(
            asset=asset,
            details=_build_details(output),
            active=None,
        )
        return ScanOutput(findings=tuple(findings), observations=(observation,))
