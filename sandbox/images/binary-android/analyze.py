"""Static Android APK manifest, signing, and network security config analyzer (#105).

    python /opt/binary-android/analyze.py /input/artifact

Never executes, emulates, or decrypts the input. Prints one JSON document to stdout:
- Exit 0: {"version": 1, "status": "ok", "format": ..., "android": {...} | null}
- Exit 3: {"version": 1, "status": "rejected", "reason": "<code>"}
- Exit 4: {"version": 1, "status": "error", "reason": "<code>"}
"""

import argparse
import hashlib
import json
import os
import posixpath
import re
import stat
import struct
import sys
import zipfile
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

from loguru import logger

logger.remove()

from androguard.core.apk import APK  # noqa: E402
from androguard.core.axml import AXMLPrinter  # noqa: E402
from asn1crypto import x509  # noqa: E402
from lxml import etree  # noqa: E402

VERSION = 1
EXIT_OK = 0
EXIT_REJECTED = 3
EXIT_ERROR = 4

MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_CD_BYTES = 4 * 1024 * 1024
MAX_CD_ENTRIES = 50_000
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_ARSC_BYTES = 32 * 1024 * 1024
MAX_XML_BYTES = 1024 * 1024
MAX_META_INF_BYTES = 2 * 1024 * 1024
MAX_RATIO_CHECK_BYTES = 1024 * 1024
MAX_COMPRESSION_RATIO = 100

MAX_PERMISSIONS = 200
MAX_COMPONENTS = 100
MAX_DEEP_LINKS = 100
MAX_NSC_DOMAINS = 50
MAX_CERTIFICATES = 16
MAX_STRING_LEN = 256
MAX_DN_LEN = 512
MAX_VERSION_NAME_LEN = 128
MAX_VERSION_CODE_LEN = 64
MAX_SCHEME_LEN = 64
_MIN_SDK_INT = 1
_MAX_SDK_INT = 1000

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_AXML_MAGIC = b"\x03\x00\x08\x00"
_ELF_MAGIC = b"\x7fELF"
_PE_OPT_MAGICS = {0x10B, 0x20B}
_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
}
_FAT_MAGICS = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
_ZIP_MAGIC = b"PK\x03\x04"
_ZIP_END = struct.Struct("<4s4H2LH")
_ZIP_ENTRY = struct.Struct("<4s6H3L5H2L")
_ZIP_MAX_COMMENT = 0xFFFF
_APP_DIR_RE = re.compile(rb"Payload/[^/]+\.app/")
_PE_DOS_HEADER_BYTES = 64
_PE_LFANEW_OFFSET = 60
_JAVA_CLASS_MIN_MAJOR = 45
_MAX_FAT_ARCHS = 16
_LEGACY_PROVIDER_EXPORT_SDK = 16
_ZIP_SYMLINK_MODE = 0o120000
_ZIP_ENCRYPTED_FLAG = 0x1
_MAX_PORT = 65535
_RES_ID_RE = re.compile(r"^@(?:0x)?([0-9a-fA-F]{8})$")
_UNSAFE_XML_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

# Curated AOSP dangerous/runtime permissions (API 23-35) so newer runtime permissions are detected
# even when androguard's bundled permission map lacks newer API levels.
_AOSP_DANGEROUS_PERMISSIONS = frozenset(
    {
        "android.permission.ACCEPT_HANDOVER",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_MEDIA_LOCATION",
        "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.ADD_VOICEMAIL",
        "android.permission.ANSWER_PHONE_CALLS",
        "android.permission.BLUETOOTH_ADVERTISE",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.BODY_SENSORS",
        "android.permission.BODY_SENSORS_BACKGROUND",
        "android.permission.CALL_PHONE",
        "android.permission.CAMERA",
        "android.permission.GET_ACCOUNTS",
        "android.permission.NEARBY_WIFI_DEVICES",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.READ_CALENDAR",
        "android.permission.READ_CALL_LOG",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_AUDIO",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_MMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.RECEIVE_WAP_PUSH",
        "android.permission.RECORD_AUDIO",
        "android.permission.SEND_SMS",
        "android.permission.USE_SIP",
        "android.permission.UWB_RANGING",
        "android.permission.WRITE_CALENDAR",
        "android.permission.WRITE_CALL_LOG",
        "android.permission.WRITE_CONTACTS",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "com.android.voicemail.permission.ADD_VOICEMAIL",
    }
)

# Publicly known AOSP default test/shared signing certificate SHA-256 digests.
_KNOWN_AOSP_TEST_CERT_SHA256 = frozenset(
    {
        "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc",
        "61ed377e85d386a8dfee6b864bd85b0bfaa5af8136d451c2df6f51b71f0e632f",
    }
)

_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
_LAUNCHER_CATEGORIES = frozenset(
    {
        "android.intent.category.LAUNCHER",
        "android.intent.category.LEANBACK_LAUNCHER",
    }
)


class BinaryRejected(Exception):
    """Input is unsupported, malformed, or exceeds bounds; `reason` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _open_no_follow(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def _sanitize_str(value: str, max_len: int = MAX_STRING_LEN) -> str:
    cleaned = "".join(ch for ch in value if ch.isprintable())
    return cleaned[:max_len]


def _sanitize_optional(value: str | None, max_len: int = MAX_STRING_LEN) -> str | None:
    if value is None:
        return None
    cleaned = _sanitize_str(value, max_len=max_len).strip()
    return cleaned or None


def _parse_bool(value: str | None) -> bool | None:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


def _parse_int(value: str | int | None) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = value.strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _parse_sdk_int(value: str | int | None) -> int | None:
    parsed = _parse_int(value)
    if parsed is None or not (_MIN_SDK_INT <= parsed <= _MAX_SDK_INT):
        return None
    return parsed


def _clamp_sdk_int(value: str | int | None) -> int:
    parsed = _parse_int(value)
    if parsed is None:
        return _MIN_SDK_INT
    return max(_MIN_SDK_INT, min(parsed, _MAX_SDK_INT))


def _read_exact(source: BinaryIO, offset: int, size: int) -> bytes:
    source.seek(offset)
    data = source.read(size)
    if len(data) != size:
        raise BinaryRejected("corrupt_binary")
    return data


def _sniff_zip_kind(source: BinaryIO, size: int) -> str:
    tail_start = max(0, size - _ZIP_END.size - _ZIP_MAX_COMMENT)
    tail = _read_exact(source, tail_start, size - tail_start)
    end = len(tail) - _ZIP_END.size + 1
    found = -1
    while end > 0:
        idx = tail.rfind(b"PK\x05\x06", 0, end + 3)
        if idx >= 0 and idx + _ZIP_END.size + _ZIP_END.unpack_from(tail, idx)[7] == len(tail):
            found = idx
            break
        end = idx
    if found < 0:
        raise BinaryRejected("corrupt_binary")
    _, disk, cd_disk, _, total, cd_size, cd_offset, _ = _ZIP_END.unpack_from(tail, found)
    if disk or cd_disk or cd_offset + cd_size > tail_start + found:
        raise BinaryRejected("corrupt_binary")
    if cd_size > MAX_CD_BYTES or total > MAX_CD_ENTRIES:
        raise BinaryRejected("unsupported_format")
    directory = _read_exact(source, cd_offset, cd_size)
    seen = pos = 0
    apk = ipa = False
    while seen < total and pos + _ZIP_ENTRY.size <= len(directory):
        fields = _ZIP_ENTRY.unpack_from(directory, pos)
        name_at = pos + _ZIP_ENTRY.size
        pos = name_at + sum(fields[10:13])
        if fields[0] != b"PK\x01\x02" or pos > len(directory):
            raise BinaryRejected("corrupt_binary")
        name = directory[name_at : name_at + fields[10]]
        apk = apk or name == b"AndroidManifest.xml"
        ipa = ipa or _APP_DIR_RE.match(name) is not None
        seen += 1
    if seen != total or pos != cd_size:
        raise BinaryRejected("corrupt_binary")
    if apk and ipa:
        raise BinaryRejected("unsupported_format")
    if apk:
        return "apk"
    if ipa:
        return "ipa"
    raise BinaryRejected("unsupported_format")


def _sniff_pe_header(source: BinaryIO, size: int) -> str:
    if size < _PE_DOS_HEADER_BYTES:
        raise BinaryRejected("corrupt_binary")
    (lfanew,) = struct.unpack_from(
        "<L", _read_exact(source, 0, _PE_DOS_HEADER_BYTES), _PE_LFANEW_OFFSET
    )
    coff = struct.Struct("<4sH18xH")
    if lfanew + coff.size > size:
        raise BinaryRejected("corrupt_binary")
    sig, _, opt_magic = coff.unpack(_read_exact(source, lfanew, coff.size))
    if sig != b"PE\0\0" or opt_magic not in _PE_OPT_MAGICS:
        raise BinaryRejected("corrupt_binary")
    return "pe"


def _sniff_fat_header(source: BinaryIO) -> str:
    (count,) = struct.unpack(">L", _read_exact(source, 4, 4))
    if count == 0:
        raise BinaryRejected("corrupt_binary")
    if count >= _JAVA_CLASS_MIN_MAJOR:
        raise BinaryRejected("unsupported_format")
    if count > _MAX_FAT_ARCHS:
        raise BinaryRejected("unsupported_format")
    return "macho_fat"


def _sniff_format(path: Path) -> str:
    with open(path, "rb", opener=_open_no_follow) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        size = info.st_size
        if size > MAX_INPUT_BYTES:
            raise BinaryRejected("input_too_large")
        magic = source.read(4)
        if magic == _ELF_MAGIC:
            return "elf"
        if magic.startswith(b"MZ"):
            return _sniff_pe_header(source, size)
        if magic in _MACHO_MAGICS:
            return "macho"
        if magic in _FAT_MAGICS:
            return _sniff_fat_header(source)
        if magic == _ZIP_MAGIC:
            return _sniff_zip_kind(source, size)
    raise BinaryRejected("unsupported_format")


def _entry_limit(name: str) -> int | None:
    if name == "AndroidManifest.xml":
        return MAX_MANIFEST_BYTES
    if name == "resources.arsc":
        return MAX_ARSC_BYTES
    if name.startswith("res/xml") and name.endswith(".xml"):
        return MAX_XML_BYTES
    if name.startswith("META-INF/"):
        return MAX_META_INF_BYTES
    return None


def _check_zip_entry_bounds(info: zipfile.ZipInfo, limit: int | None) -> None:
    if (info.external_attr >> 16) & 0o170000 == _ZIP_SYMLINK_MODE:
        raise BinaryRejected("corrupt_binary")
    if limit is not None and info.flag_bits & _ZIP_ENCRYPTED_FLAG:
        raise BinaryRejected("corrupt_binary")
    if limit is not None and info.file_size > limit:
        raise BinaryRejected("input_too_large")
    if info.file_size > MAX_RATIO_CHECK_BYTES:
        compressed = max(1, info.compress_size)
        if info.file_size / compressed > MAX_COMPRESSION_RATIO:
            raise BinaryRejected("ratio_cap")


def _preflight_apk_zip(path: Path) -> None:
    try:
        with open(path, "rb", opener=_open_no_follow) as source, zipfile.ZipFile(source, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_CD_ENTRIES:
                raise BinaryRejected("unsupported_format")
            has_manifest = False
            for info in infos:
                if info.is_dir():
                    continue
                has_manifest = has_manifest or info.filename == "AndroidManifest.xml"
                _check_zip_entry_bounds(info, _entry_limit(info.filename))
            if not has_manifest:
                raise BinaryRejected("corrupt_binary")
    except zipfile.BadZipFile as exc:
        raise BinaryRejected("corrupt_binary") from exc


def _read_bounded_zip_member(path: Path, member: str, limit: int) -> bytes | None:
    with open(path, "rb", opener=_open_no_follow) as source, zipfile.ZipFile(source, "r") as zf:
        try:
            info = zf.getinfo(member)
        except KeyError:
            return None
        _check_zip_entry_bounds(info, limit)
        chunks: list[bytes] = []
        total = 0
        with zf.open(info, "r") as entry:
            while chunk := entry.read(65536):
                total += len(chunk)
                if total > limit:
                    raise BinaryRejected("input_too_large")
                if total > MAX_RATIO_CHECK_BYTES:
                    compressed = max(1, info.compress_size)
                    if total / compressed > MAX_COMPRESSION_RATIO:
                        raise BinaryRejected("ratio_cap")
                chunks.append(chunk)
        return b"".join(chunks)


def _resolve_component_name(package: str | None, raw_name: str | None) -> str:
    if not raw_name:
        return ""
    name = raw_name.strip()
    if package:
        if name.startswith("."):
            name = f"{package}{name}"
        elif "." not in name:
            name = f"{package}.{name}"
    return _sanitize_str(name)


def _extract_permissions(apk: APK, manifest: etree._Element) -> tuple[list[str], bool, list[str]]:
    perms: set[str] = set()
    for raw in apk.get_permissions() or ():
        if isinstance(raw, str) and (cleaned := _sanitize_optional(raw)):
            perms.add(cleaned)
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for elem in manifest.findall(tag):
            if cleaned := _sanitize_optional(elem.get(f"{ANDROID_NS}name")):
                perms.add(cleaned)

    ordered = sorted(perms)
    truncated = len(ordered) > MAX_PERMISSIONS
    capped = ordered[:MAX_PERMISSIONS]

    dangerous: set[str] = set()
    details = _safe_call(apk.get_details_permissions) or {}
    if isinstance(details, dict):
        for perm_name, info in details.items():
            if not isinstance(perm_name, str):
                continue
            level = str(info[0]).lower() if isinstance(info, (list, tuple)) and info else ""
            if "dangerous" in level and (cleaned := _sanitize_optional(perm_name)):
                dangerous.add(cleaned)
    for perm_name in ordered:
        if perm_name in _AOSP_DANGEROUS_PERMISSIONS:
            dangerous.add(perm_name)

    return capped, truncated, sorted(dangerous)[:MAX_PERMISSIONS]


def _resolve_nsc_path(apk: APK, ref: str, zip_names: set[str]) -> str | None:
    cleaned = ref.strip()
    if not cleaned:
        return None
    if cleaned in zip_names:
        return cleaned
    if cleaned.startswith("@xml/"):
        name = cleaned.removeprefix("@xml/").removesuffix(".xml")
        candidate = f"res/xml/{name}.xml"
        if candidate in zip_names:
            return candidate
        for zname in sorted(zip_names):
            if zname.startswith("res/xml") and zname.endswith(f"/{name}.xml"):
                return zname
    res_match = _RES_ID_RE.fullmatch(cleaned)
    res_id = int(res_match.group(1), 16) if res_match else _parse_int(cleaned)
    if res_id is not None:
        arsc = _safe_call(apk.get_android_resources)
        if arsc is not None:
            resolved = _safe_call(lambda: arsc.get_resolved_res_configs(res_id)) or []
            for _cfg, val in resolved:
                if isinstance(val, str):
                    norm = posixpath.normpath(val.lstrip("/"))
                    if norm in zip_names:
                        return norm
    return None


def _parse_xml_bytes(raw: bytes) -> etree._Element | None:
    if raw.startswith(_AXML_MAGIC):
        printer = AXMLPrinter(raw)
        return printer.get_xml_obj()
    if _UNSAFE_XML_DECL_RE.search(raw):
        raise BinaryRejected("corrupt_binary")
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        dtd_validation=False,
        load_dtd=False,
        huge_tree=False,
    )
    return etree.fromstring(raw, parser=parser)


def _trust_anchors_use_user_cas(elem: etree._Element) -> bool | None:
    anchors = elem.find("trust-anchors")
    if anchors is None:
        return None
    for cert in anchors.findall("certificates"):
        src = (cert.get("src") or "").strip().lower()
        if src == "user":
            return True
    return False


def _parse_network_security_config(apk: APK, path: Path, ref: str | None) -> dict[str, Any] | None:
    if not ref:
        return None
    with open(path, "rb", opener=_open_no_follow) as source, zipfile.ZipFile(source, "r") as zf:
        zip_names = {info.filename for info in zf.infolist() if not info.is_dir()}
    resolved_path = _resolve_nsc_path(apk, ref, zip_names)
    if resolved_path is None:
        return {
            "config_path": None,
            "parsed": False,
            "base_cleartext_permitted": None,
            "base_trusts_user_cas": False,
            "cleartext_domains": [],
            "user_ca_domains": [],
            "debug_overrides_user_cas": False,
        }
    raw = _read_bounded_zip_member(path, resolved_path, MAX_XML_BYTES)
    if raw is None:
        return {
            "config_path": _sanitize_optional(resolved_path),
            "parsed": False,
            "base_cleartext_permitted": None,
            "base_trusts_user_cas": False,
            "cleartext_domains": [],
            "user_ca_domains": [],
            "debug_overrides_user_cas": False,
        }
    try:
        root = _parse_xml_bytes(raw)
    except BinaryRejected:
        raise
    except Exception:
        return {
            "config_path": _sanitize_optional(resolved_path),
            "parsed": False,
            "base_cleartext_permitted": None,
            "base_trusts_user_cas": False,
            "cleartext_domains": [],
            "user_ca_domains": [],
            "debug_overrides_user_cas": False,
        }
    if root is None:
        return None

    base_elem = root.find("base-config")
    base_cleartext: bool | None = None
    base_user_cas = False
    if base_elem is not None:
        base_cleartext = _parse_bool(base_elem.get("cleartextTrafficPermitted"))
        base_user_cas = _trust_anchors_use_user_cas(base_elem) is True

    cleartext_domains: set[str] = set()
    user_ca_domains: set[str] = set()

    def walk_domain_config(
        node: etree._Element,
        parent_cleartext: bool | None,
        parent_user_cas: bool,
    ) -> None:
        own_cleartext = _parse_bool(node.get("cleartextTrafficPermitted"))
        eff_cleartext = parent_cleartext if own_cleartext is None else own_cleartext
        own_user_cas = _trust_anchors_use_user_cas(node)
        eff_user_cas = parent_user_cas if own_user_cas is None else own_user_cas
        for dom in node.findall("domain"):
            if dom.text:
                cleaned = _sanitize_str(dom.text).strip().lower()
                if cleaned:
                    if eff_cleartext is True:
                        cleartext_domains.add(cleaned)
                    if eff_user_cas:
                        user_ca_domains.add(cleaned)
        for child in node.findall("domain-config"):
            walk_domain_config(child, eff_cleartext, eff_user_cas)

    for top_dc in root.findall("domain-config"):
        walk_domain_config(top_dc, base_cleartext, base_user_cas)

    debug_elem = root.find("debug-overrides")
    debug_user_cas = bool(debug_elem is not None and _trust_anchors_use_user_cas(debug_elem))

    return {
        "config_path": _sanitize_optional(resolved_path),
        "parsed": True,
        "base_cleartext_permitted": base_cleartext,
        "base_trusts_user_cas": base_user_cas,
        "cleartext_domains": sorted(cleartext_domains)[:MAX_NSC_DOMAINS],
        "user_ca_domains": sorted(user_ca_domains)[:MAX_NSC_DOMAINS],
        "debug_overrides_user_cas": debug_user_cas,
    }


def _is_pure_launcher(kind: str, filters: list[etree._Element]) -> bool:
    if kind not in {"activity", "activity-alias"} or not filters:
        return False
    for flt in filters:
        actions = {el.get(f"{ANDROID_NS}name") for el in flt.findall("action")}
        categories = {el.get(f"{ANDROID_NS}name") for el in flt.findall("category")}
        has_network_data = any(
            el.get(f"{ANDROID_NS}host") or el.get(f"{ANDROID_NS}scheme")
            for el in flt.findall("data")
        )
        if has_network_data:
            return False
        if actions != {"android.intent.action.MAIN"} or not (categories & _LAUNCHER_CATEGORIES):
            return False
    return True


def _collect_filter_links(
    name: str,
    filters: list[etree._Element],
    links: set[tuple[str, str | None, str, int | None, bool]],
) -> None:
    for flt in filters:
        auto_verify = _parse_bool(flt.get(f"{ANDROID_NS}autoVerify")) is True
        schemes: set[str] = set()
        hosts: set[str] = set()
        ports: set[int] = set()
        for data in flt.findall("data"):
            if raw_scheme := _sanitize_optional(
                data.get(f"{ANDROID_NS}scheme"), max_len=MAX_SCHEME_LEN
            ):
                schemes.add(raw_scheme.lower())
            if raw_host := _sanitize_optional(data.get(f"{ANDROID_NS}host")):
                host = raw_host.lower().removeprefix("*.")
                if host and host != "*":
                    hosts.add(host)
            raw_port = _parse_int(data.get(f"{ANDROID_NS}port"))
            if raw_port is not None and 1 <= raw_port <= _MAX_PORT:
                ports.add(raw_port)
        if not hosts:
            continue
        scheme_opts: list[str | None] = sorted(schemes) if schemes else [None]
        port_opts: list[int | None] = sorted(ports) if ports else [None]
        for host in sorted(hosts):
            for scheme in scheme_opts:
                for port in port_opts:
                    links.add((name, scheme, host, port, auto_verify))


def _evaluate_exported_component(
    elem: etree._Element,
    *,
    kind: str,
    name: str,
    filters: list[etree._Element],
    eff_min: int,
    eff_target: int,
    app_permission: str | None,
) -> dict[str, Any] | None:
    explicit_exported = _parse_bool(elem.get(f"{ANDROID_NS}exported"))
    if explicit_exported is not None:
        is_exported = explicit_exported
    elif kind == "provider":
        is_exported = (
            eff_min <= _LEGACY_PROVIDER_EXPORT_SDK and eff_target <= _LEGACY_PROVIDER_EXPORT_SDK
        )
    else:
        is_exported = bool(filters)
    if not is_exported:
        return None

    perm = _sanitize_optional(elem.get(f"{ANDROID_NS}permission"))
    read_perm = _sanitize_optional(elem.get(f"{ANDROID_NS}readPermission"))
    write_perm = _sanitize_optional(elem.get(f"{ANDROID_NS}writePermission"))
    if kind == "provider":
        is_protected = bool(perm or app_permission or (read_perm and write_perm))
    else:
        is_protected = bool(perm or app_permission)
    return {
        "kind": kind,
        "name": name,
        "permission": perm,
        "read_permission": read_perm,
        "write_permission": write_perm,
        "protected": is_protected,
        "is_launcher": _is_pure_launcher(kind, filters),
        "explicit_exported": explicit_exported,
    }


def _extract_components_and_links(
    manifest: etree._Element,
    *,
    package: str | None,
    min_sdk: int | None,
    target_sdk: int | None,
    app_permission: str | None,
) -> tuple[list[dict[str, Any]], bool, list[dict[str, Any]], bool]:
    app = manifest.find("application")
    if app is None:
        return [], False, [], False
    if _parse_bool(app.get(f"{ANDROID_NS}enabled")) is False:
        return [], False, [], False

    exported: list[dict[str, Any]] = []
    links: set[tuple[str, str | None, str, int | None, bool]] = set()
    eff_min = min_sdk if min_sdk is not None else 1
    eff_target = target_sdk if target_sdk is not None else eff_min

    for kind in _COMPONENT_TAGS:
        for elem in app.findall(kind):
            if _parse_bool(elem.get(f"{ANDROID_NS}enabled")) is False:
                continue
            name = _resolve_component_name(package, elem.get(f"{ANDROID_NS}name"))
            if not name:
                continue
            filters = elem.findall("intent-filter")
            _collect_filter_links(name, filters, links)
            entry = _evaluate_exported_component(
                elem,
                kind=kind,
                name=name,
                filters=filters,
                eff_min=eff_min,
                eff_target=eff_target,
                app_permission=app_permission,
            )
            if entry is not None:
                exported.append(entry)

    exported.sort(key=lambda c: (c["kind"], c["name"]))
    comp_truncated = len(exported) > MAX_COMPONENTS

    sorted_links = sorted(links, key=lambda item: (item[2], item[1] or "", item[3] or 0, item[0]))
    links_truncated = len(sorted_links) > MAX_DEEP_LINKS
    deep_links = [
        {
            "component": comp,
            "scheme": scheme,
            "host": host,
            "port": port,
            "auto_verify": auto_verify,
        }
        for comp, scheme, host, port, auto_verify in sorted_links[:MAX_DEEP_LINKS]
    ]
    return exported[:MAX_COMPONENTS], comp_truncated, deep_links, links_truncated


def _safe_call(fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except Exception:
        return None


def _format_iso_utc(value: Any) -> str | None:
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat()
    return None


def _is_debug_cert(cert: x509.Certificate, sha256: str) -> bool:
    if sha256 in _KNOWN_AOSP_TEST_CERT_SHA256:
        return True
    for name in (cert.subject, cert.issuer):
        chosen = name.chosen
        if chosen is None:
            continue
        for rdn in chosen:
            for attr in rdn:
                if attr["type"].native in {
                    "common_name",
                    "organization_name",
                    "organizational_unit_name",
                }:
                    val = str(attr["value"].native).strip().lower()
                    if "android debug" in val:
                        return True
    return False


def _extract_signing(apk: APK) -> dict[str, Any]:
    schemes: list[str] = []
    for label, check in (
        ("v1", apk.is_signed_v1),
        ("v2", apk.is_signed_v2),
        ("v3", apk.is_signed_v3),
        ("v3.1", apk.is_signed_v31),
    ):
        if _safe_call(check):
            schemes.append(label)

    raw_certs: list[x509.Certificate] = []
    certs_list = _safe_call(apk.get_certificates)
    if isinstance(certs_list, list):
        raw_certs.extend(c for c in certs_list if isinstance(c, x509.Certificate))
    if not raw_certs:
        for getter in (
            apk.get_certificates_v1,
            apk.get_certificates_v2,
            apk.get_certificates_v3,
            apk.get_certificates_v31,
        ):
            found = _safe_call(getter)
            if isinstance(found, list):
                raw_certs.extend(c for c in found if isinstance(c, x509.Certificate))

    seen_sha: set[str] = set()
    certificates: list[dict[str, Any]] = []
    for cert in raw_certs:
        der = _safe_call(cert.dump)
        if not isinstance(der, bytes):
            continue
        sha256 = hashlib.sha256(der).hexdigest()
        if sha256 in seen_sha:
            continue
        seen_sha.add(sha256)
        subject = _sanitize_str(cert.subject.human_friendly, max_len=MAX_DN_LEN)
        issuer = _sanitize_str(cert.issuer.human_friendly, max_len=MAX_DN_LEN)
        validity = cert["tbs_certificate"]["validity"]
        not_before = _format_iso_utc(validity["not_before"].native)
        not_after = _format_iso_utc(validity["not_after"].native)
        certificates.append(
            {
                "sha256": sha256,
                "subject": subject,
                "issuer": issuer,
                "not_before": not_before,
                "not_after": not_after,
                "self_signed": cert.subject.dump() == cert.issuer.dump(),
                "is_debug": _is_debug_cert(cert, sha256),
            }
        )
        if len(certificates) >= MAX_CERTIFICATES:
            break

    return {
        "signed": bool(schemes),
        "schemes": schemes,
        "certificates": certificates,
    }


def analyze_apk(path: Path) -> dict[str, Any]:
    """Analyze a binary file; return Android metadata for APKs or null for other formats."""
    fmt = _sniff_format(path)
    if fmt != "apk":
        return {"version": VERSION, "status": "ok", "format": fmt, "android": None}

    _preflight_apk_zip(path)
    try:
        apk = APK(str(path))
    except Exception as exc:
        raise BinaryRejected("corrupt_binary") from exc

    if not apk.is_valid_APK():
        raise BinaryRejected("corrupt_binary")
    manifest = apk.get_android_manifest_xml()
    if manifest is None:
        raise BinaryRejected("corrupt_binary")

    package = _sanitize_optional(apk.get_package())
    version_code = _sanitize_optional(
        str(apk.get_androidversion_code()) if apk.get_androidversion_code() is not None else None,
        max_len=MAX_VERSION_CODE_LEN,
    )
    version_name = _sanitize_optional(apk.get_androidversion_name(), max_len=MAX_VERSION_NAME_LEN)
    min_sdk = _parse_sdk_int(apk.get_min_sdk_version())
    target_sdk = _parse_sdk_int(apk.get_target_sdk_version())
    effective_target = _clamp_sdk_int(apk.get_effective_target_sdk_version())

    app = manifest.find("application")
    debuggable = False
    allow_backup: bool | None = None
    data_extraction_rules = False
    uses_cleartext_traffic: bool | None = None
    nsc_ref: str | None = None
    app_permission: str | None = None
    if app is not None:
        debuggable = _parse_bool(app.get(f"{ANDROID_NS}debuggable")) is True
        allow_backup = _parse_bool(app.get(f"{ANDROID_NS}allowBackup"))
        data_extraction_rules = bool(app.get(f"{ANDROID_NS}dataExtractionRules"))
        uses_cleartext_traffic = _parse_bool(app.get(f"{ANDROID_NS}usesCleartextTraffic"))
        nsc_ref = _sanitize_optional(app.get(f"{ANDROID_NS}networkSecurityConfig"))
        app_permission = _sanitize_optional(app.get(f"{ANDROID_NS}permission"))

    permissions, permissions_truncated, dangerous_permissions = _extract_permissions(apk, manifest)
    nsc = _parse_network_security_config(apk, path, nsc_ref)
    exported, comp_truncated, deep_links, links_truncated = _extract_components_and_links(
        manifest,
        package=package,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        app_permission=app_permission,
    )
    signing = _extract_signing(apk)

    return {
        "version": VERSION,
        "status": "ok",
        "format": "apk",
        "android": {
            "package": package,
            "version_code": version_code,
            "version_name": version_name,
            "min_sdk": min_sdk,
            "target_sdk": target_sdk,
            "effective_target_sdk": effective_target,
            "permissions": permissions,
            "permissions_truncated": permissions_truncated,
            "dangerous_permissions": dangerous_permissions,
            "debuggable": debuggable,
            "allow_backup": allow_backup,
            "data_extraction_rules": data_extraction_rules,
            "uses_cleartext_traffic": uses_cleartext_traffic,
            "network_security_config_ref": nsc_ref,
            "network_security_config": nsc,
            "exported_components": exported,
            "exported_components_truncated": comp_truncated,
            "deep_links": deep_links,
            "deep_links_truncated": links_truncated,
            "signing": signing,
        },
    }


def _emit(payload: dict[str, Any], exit_code: int) -> int:
    encoded = json.dumps(payload, ensure_ascii=False)
    if len(encoded.encode("utf-8")) > MAX_OUTPUT_BYTES:
        print(json.dumps({"version": VERSION, "status": "rejected", "reason": "output_too_large"}))
        return EXIT_REJECTED
    print(encoded)
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="analyze", description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    try:
        result = analyze_apk(args.file)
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
