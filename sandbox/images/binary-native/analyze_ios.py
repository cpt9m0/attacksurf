"""Static iOS IPA analyzer inside the `binary-native` sandbox (#107).

    python /opt/binary-native/analyze_ios.py /input/artifact

Never executes, emulates, or decrypts the input. Prints one JSON document to stdout:
- Exit 0: {"version": 1, "status": "ok", "format": ..., "ios": {...} | null}
- Exit 3: {"version": 1, "status": "rejected", "reason": "<code>"}
- Exit 4: {"version": 1, "status": "error", "reason": "<code>"}
"""

import argparse
import json
import os
import re
import sys
import zipfile
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import lief

_ANALYZER_DIR = str(Path(__file__).resolve().parent)
if _ANALYZER_DIR not in sys.path:
    sys.path.insert(0, _ANALYZER_DIR)

import ipa_common  # noqa: E402
from ipa_common import BinaryRejected  # noqa: E402

lief.logging.disable()

VERSION = 1
EXIT_OK = 0
EXIT_REJECTED = 3
EXIT_ERROR = 4

MAX_OUTPUT_BYTES = ipa_common.MAX_OUTPUT_BYTES
MAX_EXCEPTION_DOMAINS = 50
MAX_URL_TYPES = 50
MAX_URL_SCHEMES = 100
MAX_QUERIED_SCHEMES = 100
MAX_USAGE_DESCRIPTIONS = 100
MAX_BACKGROUND_MODES = 32
MAX_ENTITLEMENT_KEYS = 100
MAX_ASSOCIATED_DOMAINS = 100
MAX_CERTS = 16
MAX_FRAMEWORKS = ipa_common.MAX_IPA_FRAMEWORKS
MAX_IPA_BIN_BYTES = ipa_common.MAX_IPA_BIN_BYTES
MAX_IPA_TOTAL_BIN_BYTES = ipa_common.MAX_IPA_TOTAL_BIN_BYTES
MAX_ENCRYPTED_ENTRIES = 64

_DEVICE_FAMILY_MAP = {1: "iphone", 2: "ipad", 3: "tv", 4: "watch", 7: "vision"}
_TLS_VERSION_RANK = {"TLSv1.0": 0, "TLSv1.1": 1, "TLSv1.2": 2, "TLSv1.3": 3}
_WEAK_TLS_VERSIONS = frozenset({"TLSv1.0", "TLSv1.1"})
_ATS_OVERRIDE_KEYS = (
    "NSAllowsLocalNetworking",
    "NSAllowsArbitraryLoadsInWebContent",
    "NSAllowsArbitraryLoadsForMedia",
)
_GET_TASK_ALLOW_KEYS = ("get-task-allow", "com.apple.security.get-task-allow")
_MIN_FRAMEWORK_PARTS = 2
_MODE_PREFIX = "mode="
_MAX_PORT = 65535
_MAX_HOST_LEN = 253


def _as_str_list(
    value: object, *, limit: int, max_item_len: int = 256, lower: bool = False
) -> list[str]:
    if not isinstance(value, list):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in value:
        cleaned = ipa_common.sanitize_optional(item, max_len=max_item_len)
        if not cleaned:
            continue
        if lower:
            cleaned = cleaned.lower()
        if cleaned in seen:
            continue
        seen.add(cleaned)
        out.append(cleaned)
        if len(out) >= limit:
            break
    return out


def _format_plist_date(value: object) -> str | None:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat()
    return None


def _is_weak_ats_exception(entry: dict[str, Any]) -> bool:
    return bool(
        entry["allows_insecure_http"]
        or entry["minimum_tls_version"] in _WEAK_TLS_VERSIONS
        or not entry["requires_forward_secrecy"]
    )


def _extract_ats(info_plist: dict[str, Any]) -> dict[str, Any]:
    raw = info_plist.get("NSAppTransportSecurity")
    if not isinstance(raw, dict):
        return {
            "present": False,
            "allows_arbitrary_loads": False,
            "allows_arbitrary_loads_in_web_content": False,
            "allows_arbitrary_loads_for_media": False,
            "allows_local_networking": False,
            "has_fine_grained_override": False,
            "exception_domains": [],
            "exception_domains_truncated": False,
        }
    exceptions: list[dict[str, Any]] = []
    raw_domains = raw.get("NSExceptionDomains")
    truncated = False
    if isinstance(raw_domains, dict):
        for domain_key in sorted(k for k in raw_domains if isinstance(k, str)):
            entry = raw_domains[domain_key]
            if not isinstance(entry, dict):
                continue
            domain = ipa_common.sanitize_optional(domain_key, 256)
            if not domain:
                continue
            domain = domain.lower()
            allows_http = any(
                entry.get(key) is True
                for key in (
                    "NSExceptionAllowsInsecureHTTPLoads",
                    "NSTemporaryExceptionAllowsInsecureHTTPLoads",
                    "NSThirdPartyExceptionAllowsInsecureHTTPLoads",
                )
            )
            min_tls: str | None = None
            for key in (
                "NSExceptionMinimumTLSVersion",
                "NSTemporaryExceptionMinimumTLSVersion",
                "NSThirdPartyExceptionMinimumTLSVersion",
            ):
                candidate = ipa_common.sanitize_optional(entry.get(key), 32)
                if candidate is None:
                    continue
                if min_tls is None or _TLS_VERSION_RANK.get(candidate, 99) < _TLS_VERSION_RANK.get(
                    min_tls, 99
                ):
                    min_tls = candidate
            requires_pfs = True
            for key in (
                "NSExceptionRequiresForwardSecrecy",
                "NSTemporaryExceptionRequiresForwardSecrecy",
                "NSThirdPartyExceptionRequiresForwardSecrecy",
            ):
                if entry.get(key) is False:
                    requires_pfs = False
                    break
            exceptions.append(
                {
                    "domain": domain,
                    "includes_subdomains": entry.get("NSIncludesSubdomains") is True,
                    "allows_insecure_http": allows_http,
                    "minimum_tls_version": min_tls,
                    "requires_forward_secrecy": requires_pfs,
                }
            )
        if len(exceptions) > MAX_EXCEPTION_DOMAINS:
            # Prefer weak exceptions over benign entries before capping, then sort by domain.
            weak = [item for item in exceptions if _is_weak_ats_exception(item)]
            benign = [item for item in exceptions if not _is_weak_ats_exception(item)]
            exceptions = sorted(
                [*weak, *benign][:MAX_EXCEPTION_DOMAINS], key=lambda item: item["domain"]
            )
            truncated = True

    return {
        "present": True,
        "allows_arbitrary_loads": raw.get("NSAllowsArbitraryLoads") is True,
        "allows_arbitrary_loads_in_web_content": (
            raw.get("NSAllowsArbitraryLoadsInWebContent") is True
        ),
        "allows_arbitrary_loads_for_media": raw.get("NSAllowsArbitraryLoadsForMedia") is True,
        "allows_local_networking": raw.get("NSAllowsLocalNetworking") is True,
        "has_fine_grained_override": any(key in raw for key in _ATS_OVERRIDE_KEYS),
        "exception_domains": exceptions,
        "exception_domains_truncated": truncated,
    }


def _extract_url_types(info_plist: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str], bool]:
    raw_types = info_plist.get("CFBundleURLTypes")
    if not isinstance(raw_types, list):
        return [], [], False
    url_types: list[dict[str, Any]] = []
    custom_schemes: set[str] = set()
    truncated = False
    for entry in raw_types:
        if not isinstance(entry, dict):
            continue
        schemes = _as_str_list(
            entry.get("CFBundleURLSchemes"), limit=MAX_URL_SCHEMES, max_item_len=64, lower=True
        )
        for scheme in schemes:
            if scheme not in {"http", "https"}:
                custom_schemes.add(scheme)
        if len(url_types) < MAX_URL_TYPES:
            url_types.append(
                {
                    "name": ipa_common.sanitize_optional(entry.get("CFBundleURLName"), 256),
                    "role": ipa_common.sanitize_optional(entry.get("CFBundleTypeRole"), 64),
                    "schemes": schemes,
                }
            )
        else:
            truncated = True
    sorted_schemes = sorted(custom_schemes)
    if len(sorted_schemes) > MAX_URL_SCHEMES:
        sorted_schemes = sorted_schemes[:MAX_URL_SCHEMES]
        truncated = True
    return url_types, sorted_schemes, truncated


def _parse_associated_domain(raw: str) -> dict[str, Any] | None:
    cleaned = ipa_common.sanitize_optional(raw, 256)
    if not cleaned:
        return None
    lowered = cleaned.lower()
    if ":" not in lowered:
        return None
    service, rest = lowered.split(":", 1)
    service = service.strip()
    if not service or not re.fullmatch(r"[a-z0-9._-]+", service):
        return None
    mode: str | None = None
    if "?" in rest:
        host_part, query = rest.split("?", 1)
        for param in query.split("&"):
            if param.startswith(_MODE_PREFIX) and len(param) > len(_MODE_PREFIX):
                candidate = param[len(_MODE_PREFIX) :].strip()
                if re.fullmatch(r"[a-z0-9_+-]{1,32}", candidate):
                    mode = candidate
                break
    else:
        host_part = rest
    host_part = host_part.strip()
    port: int | None = None
    if ":" in host_part:
        host_candidate, port_str = host_part.rsplit(":", 1)
        if port_str.isdigit():
            parsed_port = int(port_str)
            if 1 <= parsed_port <= _MAX_PORT:
                port = parsed_port
                host_part = host_candidate
    wildcard = host_part.startswith("*.")
    host = host_part.removeprefix("*.").rstrip(".")
    if not host or "/" in host or " " in host or len(host) > _MAX_HOST_LEN:
        return None
    return {
        "raw": lowered,
        "service": service[:64],
        "host": host,
        "port": port,
        "wildcard": wildcard,
        "mode": mode,
    }


def _merge_associated_domains(raw_sources: Sequence[str]) -> tuple[list[dict[str, Any]], bool]:
    seen: set[str] = set()
    parsed_list: list[dict[str, Any]] = []
    for raw in raw_sources:
        parsed = _parse_associated_domain(raw)
        if parsed is None:
            continue
        key = parsed["raw"]
        if key in seen:
            continue
        seen.add(key)
        parsed_list.append(parsed)
    parsed_list.sort(
        key=lambda item: (item["host"], item["service"], item["port"] or 0, item["raw"])
    )
    truncated = len(parsed_list) > MAX_ASSOCIATED_DOMAINS
    return parsed_list[:MAX_ASSOCIATED_DOMAINS], truncated


def _summarize_entitlements(raw_list: Sequence[dict[str, Any]]) -> dict[str, Any]:
    if not raw_list:
        return {
            "present": False,
            "get_task_allow": False,
            "explicit_get_task_allow": None,
            "aps_environment": None,
            "application_identifier": None,
            "team_identifier": None,
            "associated_domains": [],
            "keychain_access_groups": [],
            "application_groups": [],
            "keys": [],
        }
    all_keys: set[str] = set()
    explicit_gta: bool | None = None
    aps_env: str | None = None
    app_id: str | None = None
    team_id: str | None = None
    assoc_domains: list[str] = []
    keychain_groups: list[str] = []
    app_groups: list[str] = []
    for ent in raw_list:
        for key in ent:
            if isinstance(key, str):
                cleaned = ipa_common.sanitize_optional(key, 128)
                if cleaned:
                    all_keys.add(cleaned)
        for gta_key in _GET_TASK_ALLOW_KEYS:
            if gta_key in ent and isinstance(ent[gta_key], bool):
                if ent[gta_key]:
                    explicit_gta = True
                elif explicit_gta is None:
                    explicit_gta = False
        if aps_env is None:
            aps_env = ipa_common.sanitize_optional(ent.get("aps-environment"), 64)
        if app_id is None:
            app_id = ipa_common.sanitize_optional(ent.get("application-identifier"), 256)
        if team_id is None:
            team_id = ipa_common.sanitize_optional(
                ent.get("com.apple.developer.team-identifier"), 64
            )
        assoc_domains.extend(
            _as_str_list(
                ent.get("com.apple.developer.associated-domains"), limit=MAX_ASSOCIATED_DOMAINS
            )
        )
        keychain_groups.extend(_as_str_list(ent.get("keychain-access-groups"), limit=50))
        app_groups.extend(_as_str_list(ent.get("com.apple.security.application-groups"), limit=50))
    dedup_assoc = list(dict.fromkeys(assoc_domains))[:MAX_ASSOCIATED_DOMAINS]
    dedup_kc = list(dict.fromkeys(keychain_groups))[:50]
    dedup_ag = list(dict.fromkeys(app_groups))[:50]
    return {
        "present": True,
        "get_task_allow": explicit_gta is True,
        "explicit_get_task_allow": explicit_gta,
        "aps_environment": aps_env,
        "application_identifier": app_id,
        "team_identifier": team_id,
        "associated_domains": dedup_assoc,
        "keychain_access_groups": dedup_kc,
        "application_groups": dedup_ag,
        "keys": sorted(all_keys)[:MAX_ENTITLEMENT_KEYS],
    }


def _parse_mobileprovision(raw_cms: bytes) -> dict[str, Any]:
    plist_bytes = ipa_common.extract_cms_signed_data_content(raw_cms)
    plist = ipa_common.parse_plist_bytes(plist_bytes, max_bytes=ipa_common.MAX_PROVISION_BYTES)
    entitlements = plist.get("Entitlements") if isinstance(plist.get("Entitlements"), dict) else {}
    get_task_allow = any(entitlements.get(key) is True for key in _GET_TASK_ALLOW_KEYS)
    provisions_all = plist.get("ProvisionsAllDevices") is True
    devices = plist.get("ProvisionedDevices")
    device_count = len(devices) if isinstance(devices, list) else 0
    if provisions_all:
        profile_type = "enterprise"
    elif get_task_allow:
        profile_type = "development"
    elif device_count > 0:
        profile_type = "ad_hoc"
    else:
        profile_type = "app_store"

    certs: list[dict[str, Any]] = []
    seen_sha: set[str] = set()
    raw_certs = plist.get("DeveloperCertificates")
    if isinstance(raw_certs, list):
        for entry in raw_certs:
            if not isinstance(entry, (bytes, bytearray)):
                continue
            summary = ipa_common.parse_x509_cert_summary(bytes(entry))
            if summary["sha256"] in seen_sha:
                continue
            seen_sha.add(summary["sha256"])
            certs.append(summary)
            if len(certs) >= MAX_CERTS:
                break

    assoc_domains = _as_str_list(
        entitlements.get("com.apple.developer.associated-domains"), limit=MAX_ASSOCIATED_DOMAINS
    )
    ent_keys = sorted(
        cleaned
        for key in entitlements
        if isinstance(key, str) and (cleaned := ipa_common.sanitize_optional(key, 128))
    )[:MAX_ENTITLEMENT_KEYS]

    return {
        "name": ipa_common.sanitize_optional(plist.get("Name"), 256),
        "app_id_name": ipa_common.sanitize_optional(plist.get("AppIDName"), 256),
        "team_name": ipa_common.sanitize_optional(plist.get("TeamName"), 256),
        "team_identifiers": _as_str_list(plist.get("TeamIdentifier"), limit=16, max_item_len=64),
        "uuid": ipa_common.sanitize_optional(plist.get("UUID"), 64),
        "profile_type": profile_type,
        "creation_date": _format_plist_date(plist.get("CreationDate")),
        "expiration_date": _format_plist_date(plist.get("ExpirationDate")),
        "provisions_all_devices": provisions_all,
        "provisioned_devices_count": device_count,
        "get_task_allow": get_task_allow,
        "associated_domains": assoc_domains,
        "entitlement_keys": ent_keys,
        "developer_certificates": certs,
    }


def _arch_name(binary: lief.MachO.Binary) -> str:
    name = getattr(binary.header.cpu_type, "name", "")
    mapping = {
        "X86_64": "x86_64",
        "X86": "x86",
        "ARM64": "arm64",
        "ARM": "arm",
        "POWERPC": "ppc",
        "POWERPC64": "ppc64",
    }
    return mapping.get(name, name.lower() or "unknown")


def _inspect_macho_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    scratch_dir: str,
    *,
    is_main: bool,
    max_bytes: int,
) -> tuple[bool, bool, list[dict[str, Any]], list[dict[str, Any]], int]:
    """Return `(signed, any_encrypted, entitlements, encrypted_slices, extracted_bytes)`."""
    tmp_path, extracted_bytes = ipa_common.extract_zip_entry_to_scratch(
        zf, info, scratch_dir, max_bytes=max_bytes, prefix="ipa-macho-"
    )
    signed = False
    encrypted = False
    entitlements: list[dict[str, Any]] = []
    encrypted_slices: list[dict[str, Any]] = []
    clean_path = ipa_common.sanitize_optional(info.filename, 256) or "unknown"
    try:
        with tmp_path.open("rb") as fh:
            magic = fh.read(4)
        if magic not in ipa_common.MACHO_MAGICS and magic not in ipa_common.FAT_MAGICS:
            return False, False, [], [], extracted_bytes
        fat = lief.MachO.parse(str(tmp_path))
        if fat is None or fat.size == 0:
            return False, False, [], [], extracted_bytes
        for idx in range(min(fat.size, ipa_common.MAX_FAT_ARCHS)):
            binary = fat.at(idx)
            if binary is None:
                continue
            if binary.has_code_signature:
                signed = True
                if is_main and binary.code_signature is not None:
                    blob = bytes(binary.code_signature.content)
                    _runtime, ent = ipa_common.parse_macho_code_signature(blob)
                    if ent is not None:
                        entitlements.append(ent)
            crypt_id, _off, _sz = ipa_common.macho_encryption_info(binary)
            if crypt_id != 0:
                encrypted = True
                encrypted_slices.append(
                    {
                        "path": clean_path,
                        "arch": _arch_name(binary),
                        "crypt_id": crypt_id,
                    }
                )
    finally:
        tmp_path.unlink(missing_ok=True)
    return signed, encrypted, entitlements, encrypted_slices, extracted_bytes


def _collect_framework_entries(
    zf: zipfile.ZipFile,
    by_name: dict[str, zipfile.ZipInfo],
    app_dir: str,
) -> list[dict[str, Any]]:
    fw_prefix = f"{app_dir}/Frameworks/"
    fw_dirs: set[str] = set()
    dylib_infos: list[zipfile.ZipInfo] = []
    for info in zf.infolist():
        if info.is_dir() or not info.filename.startswith(fw_prefix):
            continue
        rel = info.filename[len(fw_prefix) :]
        parts = rel.split("/")
        if len(parts) == 1 and parts[0].endswith(".dylib"):
            dylib_infos.append(info)
        elif len(parts) >= _MIN_FRAMEWORK_PARTS and parts[0].endswith(".framework"):
            fw_dirs.add(parts[0])

    entries: list[dict[str, Any]] = []
    for fw_dir in sorted(fw_dirs)[:MAX_FRAMEWORKS]:
        fw_name = fw_dir[: -len(".framework")]
        clean_name = ipa_common.sanitize_optional(fw_name, 128)
        if not clean_name:
            continue
        plist_info = by_name.get(f"{fw_prefix}{fw_dir}/Info.plist")
        fw_plist: dict[str, Any] = {}
        if plist_info is not None:
            try:
                raw_plist = ipa_common.read_bounded_zip_entry(
                    zf, plist_info, ipa_common.MAX_PLIST_BYTES
                )
                fw_plist = ipa_common.parse_plist_bytes(raw_plist)
            except BinaryRejected:
                fw_plist = {}
        exec_name = ipa_common.sanitize_optional(fw_plist.get("CFBundleExecutable"), 256) or fw_name
        bin_path = f"{fw_prefix}{fw_dir}/{exec_name}"
        clean_path = ipa_common.sanitize_optional(bin_path, 256)
        if not clean_path:
            continue
        entries.append(
            {
                "name": clean_name,
                "bundle_id": ipa_common.sanitize_optional(fw_plist.get("CFBundleIdentifier"), 256),
                "short_version": ipa_common.sanitize_optional(
                    fw_plist.get("CFBundleShortVersionString"), 64
                ),
                "version": ipa_common.sanitize_optional(fw_plist.get("CFBundleVersion"), 64),
                "path": clean_path,
                "info": by_name.get(bin_path),
            }
        )
    dylib_slots = max(0, MAX_FRAMEWORKS - len(entries))
    for dylib in sorted(dylib_infos, key=lambda item: item.filename)[:dylib_slots]:
        stem = dylib.filename.rsplit("/", 1)[-1]
        clean_stem = ipa_common.sanitize_optional(stem, 128)
        clean_path = ipa_common.sanitize_optional(dylib.filename, 256)
        if not clean_stem or not clean_path:
            continue
        entries.append(
            {
                "name": clean_stem,
                "bundle_id": None,
                "short_version": None,
                "version": None,
                "path": clean_path,
                "info": dylib,
            }
        )
    return entries


def _inspect_bundle_binaries(
    zf: zipfile.ZipFile,
    by_name: dict[str, zipfile.ZipInfo],
    app_dir: str,
    info_plist: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    app_stem = app_dir.rsplit("/", 1)[-1].removesuffix(".app")
    exec_name = ipa_common.sanitize_optional(info_plist.get("CFBundleExecutable"), 256) or app_stem
    main_info = by_name.get(f"{app_dir}/{exec_name}")
    scratch_dir = os.environ.get("TMPDIR", "/scratch")
    total_bytes = 0
    main_entitlements_raw: list[dict[str, Any]] = []
    encrypted_binaries: list[dict[str, Any]] = []

    if main_info is not None:
        max_bytes = min(MAX_IPA_BIN_BYTES, MAX_IPA_TOTAL_BIN_BYTES - total_bytes)
        _main_signed, _main_enc, main_entitlements_raw, enc_slices, extracted = (
            _inspect_macho_entry(zf, main_info, scratch_dir, is_main=True, max_bytes=max_bytes)
        )
        total_bytes += extracted
        encrypted_binaries.extend(enc_slices)

    frameworks: list[dict[str, Any]] = []
    for fw in _collect_framework_entries(zf, by_name, app_dir):
        fw_info = fw["info"]
        signed = False
        encrypted = False
        if fw_info is not None:
            ipa_common.check_zip_entry_bounds(fw_info, MAX_IPA_BIN_BYTES)
            remaining = MAX_IPA_TOTAL_BIN_BYTES - total_bytes
            if remaining > 0 and fw_info.file_size <= remaining:
                max_bytes = min(MAX_IPA_BIN_BYTES, remaining)
                signed, encrypted, _ents, enc_slices, extracted = _inspect_macho_entry(
                    zf, fw_info, scratch_dir, is_main=False, max_bytes=max_bytes
                )
                total_bytes += extracted
                encrypted_binaries.extend(enc_slices)
        frameworks.append(
            {
                "name": fw["name"],
                "bundle_id": fw["bundle_id"],
                "short_version": fw["short_version"],
                "version": fw["version"],
                "path": fw["path"],
                "signed": signed,
                "encrypted": encrypted,
            }
        )
    return main_entitlements_raw, encrypted_binaries, frameworks


def _extract_device_families(info_plist: dict[str, Any]) -> list[str]:
    raw_families = info_plist.get("UIDeviceFamily")
    if not isinstance(raw_families, list):
        return []
    device_families: list[str] = []
    for fam in raw_families:
        if isinstance(fam, int) and not isinstance(fam, bool):
            label = _DEVICE_FAMILY_MAP.get(fam, str(fam))
            if label not in device_families:
                device_families.append(label)
    return device_families[:16]


def analyze_ipa(path: Path) -> dict[str, Any]:
    """Analyze a single iOS IPA archive statically. Raises `BinaryRejected` or `OSError`."""
    fmt = ipa_common.sniff_format(path)
    if fmt != "ipa":
        return {"version": VERSION, "status": "ok", "format": fmt, "ios": None}

    try:
        with (
            open(path, "rb", opener=ipa_common.open_no_follow) as source,
            zipfile.ZipFile(source, "r") as zf,
        ):
            infos = zf.infolist()
            if len(infos) > ipa_common.MAX_CD_ENTRIES:
                raise BinaryRejected("unsupported_format")
            app_dir = ipa_common.find_app_bundle(zf)
            by_name = {info.filename: info for info in infos if not info.is_dir()}

            info_plist_entry = by_name.get(f"{app_dir}/Info.plist")
            if info_plist_entry is None:
                raise BinaryRejected("corrupt_binary")
            info_plist = ipa_common.parse_plist_bytes(
                ipa_common.read_bounded_zip_entry(zf, info_plist_entry, ipa_common.MAX_PLIST_BYTES)
            )
            mp_entry = by_name.get(f"{app_dir}/embedded.mobileprovision")
            mobileprovision = (
                _parse_mobileprovision(
                    ipa_common.read_bounded_zip_entry(zf, mp_entry, ipa_common.MAX_PROVISION_BYTES)
                )
                if mp_entry is not None
                else None
            )
            main_entitlements_raw, encrypted_binaries, frameworks = _inspect_bundle_binaries(
                zf, by_name, app_dir, info_plist
            )
    except zipfile.BadZipFile as exc:
        raise BinaryRejected("corrupt_binary") from exc

    entitlements = _summarize_entitlements(main_entitlements_raw)
    url_types, custom_url_schemes, url_schemes_truncated = _extract_url_types(info_plist)
    raw_assoc: list[str] = list(entitlements["associated_domains"])
    if mobileprovision is not None:
        raw_assoc.extend(mobileprovision["associated_domains"])
    associated_domains, assoc_truncated = _merge_associated_domains(raw_assoc)
    usage_descriptions = sorted(
        ipa_common.sanitize_str(key, 128)
        for key in info_plist
        if isinstance(key, str) and key.startswith("NS") and key.endswith("UsageDescription")
    )[:MAX_USAGE_DESCRIPTIONS]

    ios_payload: dict[str, Any] = {
        "app_bundle": ipa_common.sanitize_str(app_dir, 256),
        "bundle_id": ipa_common.sanitize_optional(info_plist.get("CFBundleIdentifier"), 256),
        "bundle_name": ipa_common.sanitize_optional(info_plist.get("CFBundleName"), 256),
        "display_name": ipa_common.sanitize_optional(info_plist.get("CFBundleDisplayName"), 256),
        "executable": ipa_common.sanitize_optional(info_plist.get("CFBundleExecutable"), 256),
        "version": ipa_common.sanitize_optional(info_plist.get("CFBundleVersion"), 64),
        "short_version": ipa_common.sanitize_optional(
            info_plist.get("CFBundleShortVersionString"), 64
        ),
        "min_os_version": ipa_common.sanitize_optional(info_plist.get("MinimumOSVersion"), 64),
        "platform_name": ipa_common.sanitize_optional(info_plist.get("DTPlatformName"), 64),
        "sdk_name": ipa_common.sanitize_optional(info_plist.get("DTSDKName"), 64),
        "device_families": _extract_device_families(info_plist),
        "usage_descriptions": usage_descriptions,
        "background_modes": _as_str_list(
            info_plist.get("UIBackgroundModes"), limit=MAX_BACKGROUND_MODES, max_item_len=64
        ),
        "file_sharing_enabled": bool(
            info_plist.get("UIFileSharingEnabled") is True
            or info_plist.get("LSSupportsOpeningDocumentsInPlace") is True
        ),
        "ats": _extract_ats(info_plist),
        "url_types": url_types,
        "custom_url_schemes": custom_url_schemes,
        "url_schemes_truncated": url_schemes_truncated,
        "queried_schemes": _as_str_list(
            info_plist.get("LSApplicationQueriesSchemes"),
            limit=MAX_QUERIED_SCHEMES,
            max_item_len=64,
            lower=True,
        ),
        "entitlements": entitlements,
        "mobileprovision": mobileprovision,
        "associated_domains": associated_domains,
        "associated_domains_truncated": assoc_truncated,
        "encryption": {
            "any_encrypted": bool(encrypted_binaries),
            "encrypted_binaries": encrypted_binaries[:MAX_ENCRYPTED_ENTRIES],
        },
        "frameworks": frameworks,
    }
    return {"version": VERSION, "status": "ok", "format": "ipa", "ios": ios_payload}


def _emit(payload: dict[str, Any], exit_code: int) -> int:
    encoded = json.dumps(payload, ensure_ascii=False)
    if len(encoded.encode("utf-8")) > MAX_OUTPUT_BYTES:
        print(json.dumps({"version": VERSION, "status": "rejected", "reason": "output_too_large"}))
        return EXIT_REJECTED
    print(encoded)
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="analyze_ios", description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    try:
        result = analyze_ipa(args.file)
    except BinaryRejected as rejected:
        return _emit(
            {"version": VERSION, "status": "rejected", "reason": rejected.reason}, EXIT_REJECTED
        )
    except OSError:
        return _emit({"version": VERSION, "status": "error", "reason": "io_error"}, EXIT_ERROR)
    except Exception:
        return _emit({"version": VERSION, "status": "error", "reason": "parse_error"}, EXIT_ERROR)
    return _emit(result, EXIT_OK)


if __name__ == "__main__":
    sys.exit(main())
