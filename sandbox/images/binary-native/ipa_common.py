"""Shared stdlib + LIEF helpers for static iOS IPA analysis inside `binary-native` (#107).

Never executes, emulates, or decrypts untrusted inputs. Enforces strict bounds on ZIP central
directories, entry sizes, compression ratios, plist nesting/entities, Mach-O code signatures,
and ASN.1 DER/BER CMS `SignedData` blobs (`embedded.mobileprovision`).
"""

import hashlib
import os
import plistlib
import re
import stat
import struct
import tempfile
import xml.parsers.expat
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

import lief

MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_FAT_ARCHS = 16
MAX_STRING_LEN = 256
MAX_DN_LEN = 512
MAX_CD_BYTES = 4 * 1024 * 1024
MAX_CD_ENTRIES = 50_000
MAX_PLIST_BYTES = 4 * 1024 * 1024
MAX_PROVISION_BYTES = 4 * 1024 * 1024
MAX_PLIST_DEPTH = 32
MAX_PLIST_NODES = 50_000
MAX_RATIO_CHECK_BYTES = 1024 * 1024
MAX_COMPRESSION_RATIO = 100
MAX_IPA_FRAMEWORKS = 64
MAX_IPA_BINARIES = 64
MAX_IPA_BIN_BYTES = 64 * 1024 * 1024
MAX_IPA_TOTAL_BIN_BYTES = 256 * 1024 * 1024
MAX_ASN1_DEPTH = 24
MAX_ASN1_NODES = 50_000
MAX_CS_BLOBS = 64

ZIP_SYMLINK_MODE = 0o120000
ZIP_ENCRYPTED_FLAG = 0x1

ELF_MAGIC = b"\x7fELF"
PE_OPT_MAGICS = {0x10B, 0x20B}
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
}
FAT_MAGICS = {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"}
ZIP_MAGIC = b"PK\x03\x04"
_ZIP_END = struct.Struct("<4s4H2LH")
_ZIP_ENTRY = struct.Struct("<4s6H3L5H2L")
_ZIP_MAX_COMMENT = 0xFFFF
_APP_DIR_RE = re.compile(rb"Payload/[^/]+\.app/")
_TOP_APP_RE = re.compile(r"^(Payload/([^/]+\.app))(?:/.*)?$")
_PE_DOS_HEADER_BYTES = 64
_PE_LFANEW_OFFSET = 60
_JAVA_CLASS_MIN_MAJOR = 45
_UNSAFE_XML_ENTITY_RE = re.compile(rb"<!ENTITY\b", re.IGNORECASE)

# Mach-O code signature constants
CS_MAGIC_SUPERBLOB = 0xFADE0CC0
CS_MAGIC_CODEDIRECTORY = 0xFADE0C02
CS_MAGIC_ENTITLEMENTS = 0xFADE7171
CS_MAGIC_DER_ENTITLEMENTS = 0xFADE7172
CS_RUNTIME_FLAG = 0x00010000
_CS_SUPERBLOB_HEADER_BYTES = 12
_CS_BLOB_HEADER_BYTES = 8
_CS_CODEDIR_HEADER_BYTES = 16

# ASN.1 tags & OIDs
_TAG_BOOLEAN = 0x01
_TAG_INTEGER = 0x02
_TAG_BIT_STRING = 0x03
_TAG_OCTET_STRING = 0x04
_TAG_OID = 0x06
_TAG_UTF8_STR = 0x0C
_TAG_PRINTABLE_STR = 0x13
_TAG_T61_STR = 0x14
_TAG_IA5_STR = 0x16
_TAG_UTC_TIME = 0x17
_TAG_GEN_TIME = 0x18
_TAG_BMP_STR = 0x1E
_TAG_CONSTRUCTED_OCTET_STRING = 0x24
_TAG_SEQUENCE = 0x30
_TAG_SET = 0x31
_TAG_CTX_0 = 0xA0
_TAG_CTX_16 = 0xB0
_TAG_APP_16 = 0x70
_MAX_OID_BYTES = 64

_OID_CMS_DATA = "1.2.840.113549.1.7.1"
_OID_CMS_SIGNED_DATA = "1.2.840.113549.1.7.2"
_DN_OID_LABELS = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "0.9.2342.19200300.100.1.1": "UID",
}


class BinaryRejected(Exception):
    """Input is unsupported, malformed, or exceeds bounds; `reason` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def open_no_follow(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def sanitize_str(value: str, max_len: int = MAX_STRING_LEN) -> str:
    cleaned = "".join(ch for ch in value if ch.isprintable())
    return cleaned[:max_len]


def sanitize_optional(value: object, max_len: int = MAX_STRING_LEN) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = sanitize_str(value, max_len=max_len).strip()
    return cleaned or None


def read_exact(source: BinaryIO, offset: int, size: int) -> bytes:
    source.seek(offset)
    data = source.read(size)
    if len(data) != size:
        raise BinaryRejected("corrupt_binary")
    return data


def sniff_zip_kind(source: BinaryIO, size: int) -> str:
    tail_start = max(0, size - _ZIP_END.size - _ZIP_MAX_COMMENT)
    tail = read_exact(source, tail_start, size - tail_start)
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
    directory = read_exact(source, cd_offset, cd_size)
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


_MAX_ENTRY_PATH_LEN = 1024
_ASN1_LONG_FORM = 0x80
_ASN1_MAX_LEN_OCTETS = 4
_OID_FIRST_MAX_COMBINED = 80
_UTC_TIME_LEN = 13
_UTC_YEAR_PIVOT = 50
_GEN_TIME_MIN_LEN = 15
_PAIR_LEN = 2
_CMS_TOP_MIN_CHILDREN = 2
_CMS_SD_MIN_CHILDREN = 3
_CMS_ENCAP_MIN_CHILDREN = 2


def _sniff_pe_header(source: BinaryIO, size: int) -> str:
    if size < _PE_DOS_HEADER_BYTES:
        raise BinaryRejected("corrupt_binary")
    (lfanew,) = struct.unpack_from(
        "<L", read_exact(source, 0, _PE_DOS_HEADER_BYTES), _PE_LFANEW_OFFSET
    )
    coff = struct.Struct("<4sH18xH")
    if lfanew + coff.size > size:
        raise BinaryRejected("corrupt_binary")
    sig, _, opt_magic = coff.unpack(read_exact(source, lfanew, coff.size))
    if sig != b"PE\0\0" or opt_magic not in PE_OPT_MAGICS:
        raise BinaryRejected("corrupt_binary")
    return "pe"


def _sniff_fat_header(source: BinaryIO) -> str:
    (count,) = struct.unpack(">L", read_exact(source, 4, 4))
    if count == 0:
        raise BinaryRejected("corrupt_binary")
    if count >= _JAVA_CLASS_MIN_MAJOR:
        raise BinaryRejected("unsupported_format")
    if count > MAX_FAT_ARCHS:
        raise BinaryRejected("too_many_slices")
    return "macho_fat"


def sniff_format(path: Path) -> str:
    with open(path, "rb", opener=open_no_follow) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        size = info.st_size
        if size > MAX_INPUT_BYTES:
            raise BinaryRejected("input_too_large")
        magic = source.read(4)
        if magic == ELF_MAGIC:
            return "elf"
        if magic.startswith(b"MZ"):
            return _sniff_pe_header(source, size)
        if magic in MACHO_MAGICS:
            return "macho"
        if magic in FAT_MAGICS:
            return _sniff_fat_header(source)
        if magic == ZIP_MAGIC:
            return sniff_zip_kind(source, size)
    raise BinaryRejected("unsupported_format")


def is_safe_zip_member(info: zipfile.ZipInfo) -> bool:
    name = info.filename
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        return False
    mode = (info.external_attr >> 16) & 0o170000
    if mode == ZIP_SYMLINK_MODE:
        return False
    parts = [p for p in name.split("/") if p] if info.is_dir() else name.split("/")
    return not any(part in {"", ".", ".."} for part in parts)


def check_zip_entry_bounds(info: zipfile.ZipInfo, limit: int | None) -> None:
    if not is_safe_zip_member(info):
        raise BinaryRejected("corrupt_binary")
    if limit is not None and info.flag_bits & ZIP_ENCRYPTED_FLAG:
        raise BinaryRejected("corrupt_binary")
    if limit is not None and info.file_size > limit:
        raise BinaryRejected("input_too_large")
    if info.file_size > MAX_RATIO_CHECK_BYTES:
        compressed = max(1, info.compress_size)
        if info.file_size / compressed > MAX_COMPRESSION_RATIO:
            raise BinaryRejected("ratio_cap")


def read_bounded_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Safely decompress one ZIP entry up to `limit` bytes, rejecting bombs and symlinks."""
    check_zip_entry_bounds(info, limit)
    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info, "r") as stream:
            while chunk := stream.read(65536):
                total += len(chunk)
                if total > limit:
                    raise BinaryRejected("input_too_large")
                if total > MAX_RATIO_CHECK_BYTES:
                    compressed = max(1, info.compress_size)
                    if total / compressed > MAX_COMPRESSION_RATIO:
                        raise BinaryRejected("ratio_cap")
                chunks.append(chunk)
    except NotImplementedError as exc:
        raise BinaryRejected("unsupported_format") from exc
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError) as exc:
        if isinstance(exc, BinaryRejected):
            raise
        raise BinaryRejected("corrupt_binary") from exc
    return b"".join(chunks)


def extract_zip_entry_to_scratch(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    scratch_dir: str,
    *,
    max_bytes: int,
    prefix: str = "ipa-macho-",
) -> tuple[Path, int]:
    """Safely stream one ZIP entry to a temp file up to `max_bytes`, returning `(path, size)`."""
    check_zip_entry_bounds(info, max_bytes)
    fd, raw_path = tempfile.mkstemp(prefix=prefix, dir=scratch_dir)
    tmp_path = Path(raw_path)
    total = 0
    try:
        with os.fdopen(fd, "wb") as out, zf.open(info, "r") as stream:
            while chunk := stream.read(65536):
                total += len(chunk)
                if total > max_bytes:
                    raise BinaryRejected("input_too_large")
                if total > MAX_RATIO_CHECK_BYTES:
                    compressed = max(1, info.compress_size)
                    if total / compressed > MAX_COMPRESSION_RATIO:
                        raise BinaryRejected("ratio_cap")
                out.write(chunk)
    except NotImplementedError as exc:
        tmp_path.unlink(missing_ok=True)
        raise BinaryRejected("unsupported_format") from exc
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, OSError) as exc:
        tmp_path.unlink(missing_ok=True)
        if isinstance(exc, BinaryRejected):
            raise
        raise BinaryRejected("corrupt_binary") from exc
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path, total


def find_app_bundle(zf: zipfile.ZipFile) -> str:
    """Return the single top-level `Payload/<App>.app` prefix; reject ambiguous bundles."""
    bundles: set[str] = set()
    for info in zf.infolist():
        if len(info.filename) > _MAX_ENTRY_PATH_LEN:
            continue
        match = _TOP_APP_RE.fullmatch(info.filename)
        if match is not None:
            app_dir = match.group(1)
            app_name = match.group(2)
            if app_name not in {".", "..", ".app"} and not app_name.startswith("."):
                bundles.add(app_dir)
    if len(bundles) != 1:
        raise BinaryRejected("corrupt_binary")
    return next(iter(bundles))


def _check_plist_bounds(obj: object) -> None:
    stack: list[tuple[object, int]] = [(obj, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_PLIST_NODES or depth > MAX_PLIST_DEPTH:
            raise BinaryRejected("input_too_large")
        if isinstance(current, dict):
            for key, value in current.items():
                stack.append((key, depth + 1))
                stack.append((value, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))


def _reject_xml_entities(raw: bytes) -> None:
    if _UNSAFE_XML_ENTITY_RE.search(raw):
        raise BinaryRejected("corrupt_binary")

    def _forbid_entity(*_args: object) -> None:
        raise BinaryRejected("corrupt_binary")

    parser = xml.parsers.expat.ParserCreate()
    parser.EntityDeclHandler = _forbid_entity
    parser.UnparsedEntityDeclHandler = _forbid_entity
    try:
        parser.Parse(raw, True)
    except xml.parsers.expat.ExpatError as exc:
        raise BinaryRejected("corrupt_binary") from exc


def parse_plist_bytes(raw: bytes, *, max_bytes: int = MAX_PLIST_BYTES) -> dict[str, Any]:
    """Parse XML or binary plist bytes strictly, rejecting entity declarations and huge trees."""
    if not raw:
        raise BinaryRejected("corrupt_binary")
    if len(raw) > max_bytes:
        raise BinaryRejected("input_too_large")
    if not raw.startswith(b"bplist"):
        _reject_xml_entities(raw)
    try:
        parsed = plistlib.loads(raw)
    except (
        plistlib.InvalidFileException,
        xml.parsers.expat.ExpatError,
        RecursionError,
        ValueError,
        TypeError,
        OverflowError,
        KeyError,
    ) as exc:
        raise BinaryRejected("corrupt_binary") from exc
    if not isinstance(parsed, dict):
        raise BinaryRejected("corrupt_binary")
    _check_plist_bounds(parsed)
    return parsed


# --- Bounded ASN.1 BER/DER helpers ---


class _Asn1Node:
    __slots__ = ("constructed", "indefinite", "tag", "value")

    def __init__(self, tag: int, value: bytes, *, constructed: bool, indefinite: bool) -> None:
        self.tag = tag
        self.value = value
        self.constructed = constructed
        self.indefinite = indefinite


def _read_asn1_tlv(
    buf: bytes, pos: int, end: int, *, depth: int, counter: list[int]
) -> tuple[_Asn1Node, int]:
    if depth > MAX_ASN1_DEPTH:
        raise BinaryRejected("corrupt_binary")
    counter[0] += 1
    if counter[0] > MAX_ASN1_NODES:
        raise BinaryRejected("input_too_large")
    if pos + 2 > end:
        raise BinaryRejected("corrupt_binary")
    tag = buf[pos]
    pos += 1
    first_len = buf[pos]
    pos += 1
    constructed = bool(tag & 0x20)
    if first_len < _ASN1_LONG_FORM:
        length = first_len
        if pos + length > end:
            raise BinaryRejected("corrupt_binary")
        return (
            _Asn1Node(tag, buf[pos : pos + length], constructed=constructed, indefinite=False),
            pos + length,
        )
    if first_len == _ASN1_LONG_FORM:
        if not constructed:
            raise BinaryRejected("corrupt_binary")
        value_start = pos
        cur = pos
        while True:
            if cur + 2 > end:
                raise BinaryRejected("corrupt_binary")
            if buf[cur] == 0x00 and buf[cur + 1] == 0x00:
                return (
                    _Asn1Node(tag, buf[value_start:cur], constructed=True, indefinite=True),
                    cur + 2,
                )
            _, cur = _read_asn1_tlv(buf, cur, end, depth=depth + 1, counter=counter)
    num_octets = first_len & 0x7F
    if num_octets == 0 or num_octets > _ASN1_MAX_LEN_OCTETS or pos + num_octets > end:
        raise BinaryRejected("corrupt_binary")
    length = int.from_bytes(buf[pos : pos + num_octets], "big")
    pos += num_octets
    if pos + length > end:
        raise BinaryRejected("corrupt_binary")
    return _Asn1Node(
        tag, buf[pos : pos + length], constructed=constructed, indefinite=False
    ), pos + length


def _iter_asn1_children(node: _Asn1Node, *, depth: int, counter: list[int]) -> list[_Asn1Node]:
    children: list[_Asn1Node] = []
    pos = 0
    end = len(node.value)
    while pos < end:
        child, pos = _read_asn1_tlv(node.value, pos, end, depth=depth + 1, counter=counter)
        children.append(child)
    return children


def _decode_oid(raw: bytes) -> str:
    if not raw or len(raw) > _MAX_OID_BYTES or bool(raw[-1] & 0x80):
        raise BinaryRejected("corrupt_binary")
    first = raw[0]
    parts = (
        [str(first // 40), str(first % 40)]
        if first < _OID_FIRST_MAX_COMBINED
        else ["2", str(first - _OID_FIRST_MAX_COMBINED)]
    )
    val = 0
    for byte in raw[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _collect_octet_string(
    node: _Asn1Node, *, depth: int, counter: list[int], out: bytearray
) -> None:
    if node.tag == _TAG_OCTET_STRING and not node.constructed:
        out.extend(node.value)
        if len(out) > MAX_PROVISION_BYTES:
            raise BinaryRejected("input_too_large")
        return
    if node.tag in {_TAG_OCTET_STRING, _TAG_CONSTRUCTED_OCTET_STRING} and node.constructed:
        for child in _iter_asn1_children(node, depth=depth, counter=counter):
            _collect_octet_string(child, depth=depth + 1, counter=counter, out=out)
        return
    raise BinaryRejected("corrupt_binary")


def extract_cms_signed_data_content(cms_bytes: bytes) -> bytes:
    """Unwrap an ASN.1 DER or BER CMS SignedData blob and return the inner eContent bytes."""
    if not cms_bytes:
        raise BinaryRejected("corrupt_binary")
    if len(cms_bytes) > MAX_PROVISION_BYTES:
        raise BinaryRejected("input_too_large")
    counter = [0]
    root, _ = _read_asn1_tlv(cms_bytes, 0, len(cms_bytes), depth=0, counter=counter)
    if root.tag != _TAG_SEQUENCE:
        raise BinaryRejected("corrupt_binary")
    top_children = _iter_asn1_children(root, depth=0, counter=counter)
    if len(top_children) < _CMS_TOP_MIN_CHILDREN or top_children[0].tag != _TAG_OID:
        raise BinaryRejected("corrupt_binary")
    if _decode_oid(top_children[0].value) != _OID_CMS_SIGNED_DATA:
        raise BinaryRejected("corrupt_binary")
    if top_children[1].tag != _TAG_CTX_0:
        raise BinaryRejected("corrupt_binary")
    signed_data_nodes = _iter_asn1_children(top_children[1], depth=1, counter=counter)
    if not signed_data_nodes or signed_data_nodes[0].tag != _TAG_SEQUENCE:
        raise BinaryRejected("corrupt_binary")
    sd_children = _iter_asn1_children(signed_data_nodes[0], depth=2, counter=counter)
    if len(sd_children) < _CMS_SD_MIN_CHILDREN or sd_children[2].tag != _TAG_SEQUENCE:
        raise BinaryRejected("corrupt_binary")
    encap_children = _iter_asn1_children(sd_children[2], depth=3, counter=counter)
    if len(encap_children) < _CMS_ENCAP_MIN_CHILDREN or encap_children[0].tag != _TAG_OID:
        raise BinaryRejected("corrupt_binary")
    if _decode_oid(encap_children[0].value) != _OID_CMS_DATA:
        raise BinaryRejected("corrupt_binary")
    if encap_children[1].tag != _TAG_CTX_0:
        raise BinaryRejected("corrupt_binary")
    econtent_nodes = _iter_asn1_children(encap_children[1], depth=4, counter=counter)
    if not econtent_nodes:
        raise BinaryRejected("corrupt_binary")
    out = bytearray()
    _collect_octet_string(econtent_nodes[0], depth=5, counter=counter, out=out)
    return bytes(out)


def _decode_asn1_string(node: _Asn1Node) -> str:
    if node.tag == _TAG_BMP_STR:
        return node.value.decode("utf-16-be", errors="replace")
    if node.tag in {_TAG_PRINTABLE_STR, _TAG_IA5_STR}:
        return node.value.decode("ascii", errors="replace")
    if node.tag == _TAG_T61_STR:
        return node.value.decode("latin-1", errors="replace")
    return node.value.decode("utf-8", errors="replace")


def _format_asn1_name(name_node: _Asn1Node, *, depth: int, counter: list[int]) -> str:
    if name_node.tag != _TAG_SEQUENCE:
        return ""
    parts: list[str] = []
    for rdn in _iter_asn1_children(name_node, depth=depth, counter=counter):
        if rdn.tag != _TAG_SET:
            continue
        for atv in _iter_asn1_children(rdn, depth=depth + 1, counter=counter):
            if atv.tag != _TAG_SEQUENCE:
                continue
            pair = _iter_asn1_children(atv, depth=depth + 2, counter=counter)
            if len(pair) != _PAIR_LEN or pair[0].tag != _TAG_OID:
                continue
            oid = _decode_oid(pair[0].value)
            label = _DN_OID_LABELS.get(oid, oid)
            val = sanitize_str(_decode_asn1_string(pair[1]), 128)
            if val:
                parts.append(f"{label}={val}")
    return sanitize_str(", ".join(parts), MAX_DN_LEN)


def _parse_asn1_time(node: _Asn1Node) -> str | None:
    text = node.value.decode("ascii", errors="ignore").strip()
    try:
        if node.tag == _TAG_UTC_TIME:
            if len(text) == _UTC_TIME_LEN and text.endswith("Z"):
                yy = int(text[0:2])
                year = 2000 + yy if yy < _UTC_YEAR_PIVOT else 1900 + yy
                dt = datetime(
                    year,
                    int(text[2:4]),
                    int(text[4:6]),
                    int(text[6:8]),
                    int(text[8:10]),
                    int(text[10:12]),
                    tzinfo=UTC,
                )
                return dt.isoformat()
        elif node.tag == _TAG_GEN_TIME and len(text) >= _GEN_TIME_MIN_LEN and text.endswith("Z"):
            dt = datetime(
                int(text[0:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                int(text[12:14]),
                tzinfo=UTC,
            )
            return dt.isoformat()
    except ValueError:
        return None
    return None


def parse_x509_cert_summary(der: bytes) -> dict[str, Any]:
    """Return bounded X.509 certificate metadata (SHA-256, subject, issuer, validity)."""
    sha256 = hashlib.sha256(der).hexdigest()
    subject = ""
    issuer = ""
    not_before: str | None = None
    not_after: str | None = None
    try:
        counter = [0]
        cert, _ = _read_asn1_tlv(der, 0, len(der), depth=0, counter=counter)
        if cert.tag == _TAG_SEQUENCE:
            cert_children = _iter_asn1_children(cert, depth=0, counter=counter)
            if cert_children and cert_children[0].tag == _TAG_SEQUENCE:
                tbs_children = _iter_asn1_children(cert_children[0], depth=1, counter=counter)
                idx = 0
                if tbs_children and tbs_children[0].tag == _TAG_CTX_0:
                    idx = 1  # optional version [0]
                if len(tbs_children) > idx + 4:
                    issuer = _format_asn1_name(tbs_children[idx + 2], depth=2, counter=counter)
                    validity = tbs_children[idx + 3]
                    if validity.tag == _TAG_SEQUENCE:
                        val_children = _iter_asn1_children(validity, depth=2, counter=counter)
                        if len(val_children) >= _PAIR_LEN:
                            not_before = _parse_asn1_time(val_children[0])
                            not_after = _parse_asn1_time(val_children[1])
                    subject = _format_asn1_name(tbs_children[idx + 4], depth=2, counter=counter)
    except BinaryRejected:
        pass
    return {
        "sha256": sha256,
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
    }


def parse_der_entitlements(blob: bytes) -> dict[str, Any]:
    """Bounded parser for Mach-O ASN.1 DER entitlements (`0xFADE7172`, `[APPLICATION 16]`)."""
    result: dict[str, Any] = {}
    try:
        counter = [0]
        root, _ = _read_asn1_tlv(blob, 0, len(blob), depth=0, counter=counter)
        if root.tag != _TAG_APP_16:
            return result
        top_children = _iter_asn1_children(root, depth=0, counter=counter)
        # Layout: [INTEGER version, [CONTEXT-SPECIFIC 16]/SET of SEQUENCE(UTF8String key, value)]
        dict_set = next(
            (child for child in top_children if child.tag in {_TAG_CTX_16, _TAG_SET}), None
        )
        if dict_set is None:
            return result
        for entry in _iter_asn1_children(dict_set, depth=1, counter=counter):
            if entry.tag != _TAG_SEQUENCE:
                continue
            pair = _iter_asn1_children(entry, depth=2, counter=counter)
            if len(pair) != _PAIR_LEN or pair[0].tag not in {
                _TAG_UTF8_STR,
                _TAG_IA5_STR,
                _TAG_PRINTABLE_STR,
            }:
                continue
            key = sanitize_str(_decode_asn1_string(pair[0]), 256)
            if not key:
                continue
            val_node = pair[1]
            if val_node.tag == _TAG_BOOLEAN and len(val_node.value) == 1:
                result[key] = val_node.value[0] != 0
            elif val_node.tag in {_TAG_UTF8_STR, _TAG_IA5_STR, _TAG_PRINTABLE_STR}:
                result[key] = sanitize_str(_decode_asn1_string(val_node), 256)
            elif val_node.tag == _TAG_INTEGER:
                result[key] = int.from_bytes(val_node.value, "big", signed=True)
            elif val_node.tag == _TAG_SEQUENCE:
                items = [
                    sanitize_str(_decode_asn1_string(item), 256)
                    for item in _iter_asn1_children(val_node, depth=3, counter=counter)
                    if item.tag in {_TAG_UTF8_STR, _TAG_IA5_STR, _TAG_PRINTABLE_STR}
                ]
                result[key] = [item for item in items if item]
    except BinaryRejected:
        return result
    return result


def parse_macho_code_signature(blob: bytes) -> tuple[bool, dict[str, Any] | None]:
    """Return `(hardened_runtime, entitlements_dict_or_none)` from a Mach-O SuperBlob."""
    if len(blob) < _CS_SUPERBLOB_HEADER_BYTES:
        return False, None
    magic, total_len, count = struct.unpack_from(">III", blob, 0)
    if (
        magic != CS_MAGIC_SUPERBLOB
        or total_len > len(blob)
        or count > MAX_CS_BLOBS
        or _CS_SUPERBLOB_HEADER_BYTES + count * _CS_BLOB_HEADER_BYTES > total_len
    ):
        return False, None

    hardened_runtime = False
    xml_entitlements: dict[str, Any] | None = None
    der_entitlements: dict[str, Any] | None = None
    for idx in range(count):
        _slot_type, offset = struct.unpack_from(
            ">II", blob, _CS_SUPERBLOB_HEADER_BYTES + idx * _CS_BLOB_HEADER_BYTES
        )
        if offset + _CS_BLOB_HEADER_BYTES > total_len:
            continue
        sub_magic, sub_len = struct.unpack_from(">II", blob, offset)
        if sub_len < _CS_BLOB_HEADER_BYTES or offset + sub_len > total_len:
            continue
        if sub_magic == CS_MAGIC_CODEDIRECTORY and offset + _CS_CODEDIR_HEADER_BYTES <= total_len:
            _version, flags = struct.unpack_from(">II", blob, offset + _CS_BLOB_HEADER_BYTES)
            if flags & CS_RUNTIME_FLAG:
                hardened_runtime = True
        elif sub_magic == CS_MAGIC_ENTITLEMENTS:
            payload = blob[offset + _CS_BLOB_HEADER_BYTES : offset + sub_len]
            try:
                parsed = parse_plist_bytes(payload)
            except BinaryRejected:
                parsed = None
            if parsed is not None:
                xml_entitlements = parsed
        elif sub_magic == CS_MAGIC_DER_ENTITLEMENTS and der_entitlements is None:
            payload = blob[offset + _CS_BLOB_HEADER_BYTES : offset + sub_len]
            parsed = parse_der_entitlements(payload)
            if parsed:
                der_entitlements = parsed
    return hardened_runtime, (
        xml_entitlements if xml_entitlements is not None else der_entitlements
    )


def macho_encryption_info(binary: lief.MachO.Binary) -> tuple[int, int, int]:
    """Return `(crypt_id, crypt_offset, crypt_size)` from LC_ENCRYPTION_INFO(_64)."""
    if not binary.has_encryption_info:
        return 0, 0, 0
    enc = binary.encryption_info
    if enc is None:
        return 0, 0, 0
    return int(enc.crypt_id), int(enc.crypt_offset), int(enc.crypt_size)
