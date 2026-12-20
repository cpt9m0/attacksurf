"""Static binary metadata and exploit-mitigation analyzer inside the sandbox (#102).

    python -m analyze /input/artifact   (or python /opt/binary-native/analyze.py /input/artifact)

Never executes, emulates, or decrypts the input. Prints one JSON document to stdout:
- Exit 0: {"version": 1, "status": "ok", "format": ..., "slices": [...]}
- Exit 3: {"version": 1, "status": "rejected", "reason": "<code>"}
- Exit 4: {"version": 1, "status": "error", "reason": "<code>"}
"""

import argparse
import contextlib
import json
import os
import posixpath
import re
import stat
import struct
import sys
import tempfile
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any, BinaryIO

import lief

_ANALYZER_DIR = str(Path(__file__).resolve().parent)
if _ANALYZER_DIR not in sys.path:
    sys.path.insert(0, _ANALYZER_DIR)

import ipa_common  # noqa: E402
import signatures  # noqa: E402

lief.logging.disable()

VERSION = 1
EXIT_OK = 0
EXIT_REJECTED = 3
EXIT_ERROR = 4

MAX_OUTPUT_BYTES = 1024 * 1024
MAX_FAT_ARCHS = 16
MAX_LIBRARIES = 200
MAX_RPATH_ENTRIES = 50
MAX_STRING_LEN = 256
MAX_CD_BYTES = 4 * 1024 * 1024
MAX_CD_ENTRIES = 50_000
MAX_APK_NATIVE_LIBS = 64
MAX_APK_LIB_BYTES = 32 * 1024 * 1024
MAX_APK_TOTAL_LIB_BYTES = 128 * 1024 * 1024
MAX_IPA_BINARIES = ipa_common.MAX_IPA_BINARIES
MAX_IPA_BIN_BYTES = ipa_common.MAX_IPA_BIN_BYTES
MAX_IPA_TOTAL_BIN_BYTES = ipa_common.MAX_IPA_TOTAL_BIN_BYTES
MAX_TOTAL_SLICES = 64
MAX_RATIO_CHECK_BYTES = 1024 * 1024
MAX_COMPRESSION_RATIO = 100
_ZIP_SYMLINK_MODE = 0o120000
_ZIP_ENCRYPTED_FLAG = 0x1
_APK_LIB_RE = re.compile(r"^lib/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+\.so)$")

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

# PE IMAGE_DLLCHARACTERISTICS flags
_PE_DYNAMIC_BASE = 0x0040
_PE_HIGH_ENTROPY_VA = 0x0020
_PE_NX_COMPAT = 0x0100
_PE_GUARD_CF = 0x4000

_CANARY_SYMBOLS = frozenset({"__stack_chk_fail", "__stack_chk_guard", "__intel_security_cookie"})
_UNSAFE_RPATH_PREFIXES = ("/tmp", "/var/tmp", "/dev/shm")  # noqa: S108 (RPATH pattern list)
_PE_DOS_HEADER_BYTES = 64
_PE_LFANEW_OFFSET = 60
_JAVA_CLASS_MIN_MAJOR = 45
_BITS_32 = 32
_BITS_64 = 64

_ELF_ARCH_MAP = {
    "X86_64": "x86_64",
    "I386": "x86",
    "AARCH64": "arm64",
    "ARM": "arm",
    "RISCV": "riscv",
    "PPC": "ppc",
    "PPC64": "ppc64",
    "MIPS": "mips",
    "MIPS_RS3_LE": "mips",
    "MIPS_X": "mips",
    "S390": "s390x",
    "SPARC": "sparc",
    "SPARCV9": "sparc64",
    "LOONGARCH": "loongarch",
}

_PE_ARCH_MAP = {
    "AMD64": "x86_64",
    "I386": "x86",
    "ARM64": "arm64",
    "ARM64EC": "arm64",
    "ARM64X": "arm64",
    "ARM": "arm",
    "ARMNT": "arm",
    "IA64": "ia64",
    "LOONGARCH64": "loongarch64",
    "LOONGARCH32": "loongarch32",
}

_MACHO_ARCH_MAP = {
    "X86_64": "x86_64",
    "X86": "x86",
    "ARM64": "arm64",
    "ARM": "arm",
    "POWERPC": "ppc",
    "POWERPC64": "ppc64",
}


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


def _normalize_enum(value: Any, mapping: dict[str, str], default: str = "unknown") -> str:
    name = getattr(value, "name", "")
    if not name:
        return default
    return mapping.get(name, name.lower())


def _dedupe_capped(items: list[str], limit: int) -> tuple[list[str], bool]:
    seen: set[str] = set()
    ordered: list[str] = []
    for raw in items:
        clean = _sanitize_str(raw)
        if not clean or clean in seen:
            continue
        seen.add(clean)
        ordered.append(clean)
    ordered.sort()
    truncated = len(ordered) > limit
    return ordered[:limit], truncated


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


def _sniff_format(path: Path) -> str:
    with open(path, "rb", opener=_open_no_follow) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        size = info.st_size
        magic = source.read(4)
        if magic == _ELF_MAGIC:
            return "elf"
        if magic.startswith(b"MZ"):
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
        if magic in _MACHO_MAGICS:
            return "macho"
        if magic in _FAT_MAGICS:
            (count,) = struct.unpack(">L", _read_exact(source, 4, 4))
            if count == 0:
                raise BinaryRejected("corrupt_binary")
            if count >= _JAVA_CLASS_MIN_MAJOR:  # Java class file major version shares 0xCAFEBABE
                raise BinaryRejected("unsupported_format")
            if count > MAX_FAT_ARCHS:
                raise BinaryRejected("too_many_slices")
            return "macho_fat"
        if magic == _ZIP_MAGIC:
            return _sniff_zip_kind(source, size)
    raise BinaryRejected("unsupported_format")


def _is_unsafe_rpath(entry: str) -> bool:
    if not entry or any(seg == ".." for seg in entry.split("/")):
        return True
    normalized = posixpath.normpath(re.sub(r"/+", "/", entry))
    if any(
        normalized == prefix or normalized.startswith(f"{prefix}/")
        for prefix in _UNSAFE_RPATH_PREFIXES
    ):
        return True
    return not (
        normalized.startswith("/")
        or normalized in {"$ORIGIN", "${ORIGIN}"}
        or normalized.startswith(("$ORIGIN/", "${ORIGIN}/"))
    )


def _elf_relro(binary: lief.ELF.Binary) -> str | None:
    has_dynamic = any(seg.type == lief.ELF.Segment.TYPE.DYNAMIC for seg in binary.segments)
    if not has_dynamic:
        return None
    has_relro = any(seg.type == lief.ELF.Segment.TYPE.GNU_RELRO for seg in binary.segments)
    if not has_relro:
        return "none"
    bind_now = False
    for entry in binary.dynamic_entries:
        if entry.tag == lief.ELF.DynamicEntry.TAG.BIND_NOW or (
            isinstance(entry, lief.ELF.DynamicEntryFlags)
            and (
                entry.has(lief.ELF.DynamicEntryFlags.FLAG.BIND_NOW)
                or entry.has(lief.ELF.DynamicEntryFlags.FLAG.NOW)
            )
        ):
            bind_now = True
            break
    return "full" if bind_now else "partial"


def _collect_rpaths(
    rpath_entries: Sequence[str],
    runpath_entries: Sequence[str],
) -> tuple[list[str], list[str], list[str]]:
    """Evaluate RPATH/RUNPATH safety across all entries before truncating reported lists."""
    rpath: list[str] = []
    runpath: list[str] = []
    unsafe_rpath: list[str] = []
    seen_unsafe: set[str] = set()
    for raw_entries, target in ((rpath_entries, rpath), (runpath_entries, runpath)):
        for raw in raw_entries:
            cleaned = _sanitize_str(raw)
            if len(target) < MAX_RPATH_ENTRIES:
                target.append(cleaned)
            if (
                (_is_unsafe_rpath(raw) or _is_unsafe_rpath(cleaned))
                and cleaned not in seen_unsafe
                and len(unsafe_rpath) < MAX_RPATH_ENTRIES
            ):
                seen_unsafe.add(cleaned)
                unsafe_rpath.append(cleaned)
    return rpath, runpath, unsafe_rpath


def _elf_dynamic_metadata(
    binary: lief.ELF.Binary,
) -> tuple[str | None, list[str], list[str], list[str]]:
    soname: str | None = None
    rpath_entries: list[str] = []
    runpath_entries: list[str] = []
    for entry in binary.dynamic_entries:
        if entry.tag == lief.ELF.DynamicEntry.TAG.SONAME:
            raw_name = getattr(entry, "name", "")
            if isinstance(raw_name, str) and raw_name:
                soname = _sanitize_str(raw_name) or None
        elif isinstance(entry, lief.ELF.DynamicEntryRpath):
            rpath_entries.extend(str(p) for p in entry.paths)
        elif isinstance(entry, lief.ELF.DynamicEntryRunPath):
            runpath_entries.extend(str(p) for p in entry.paths)
    rpath, runpath, unsafe_rpath = _collect_rpaths(rpath_entries, runpath_entries)
    return soname, rpath, runpath, unsafe_rpath


def _elf_file_type(binary: lief.ELF.Binary) -> str:
    ftype = binary.header.file_type
    if ftype == lief.ELF.Header.FILE_TYPE.EXEC:
        return "executable"
    if ftype == lief.ELF.Header.FILE_TYPE.DYN:
        return "executable" if binary.is_pie or binary.has_interpreter else "shared_library"
    if ftype == lief.ELF.Header.FILE_TYPE.REL:
        return "relocatable"
    if ftype == lief.ELF.Header.FILE_TYPE.CORE:
        return "core"
    return "unknown"


def _elf_slice(binary: lief.ELF.Binary) -> tuple[dict[str, Any], list[str]]:
    header = binary.header
    bitness = _BITS_64 if header.identity_class == lief.ELF.Header.CLASS.ELF64 else _BITS_32
    endianness = "big" if header.identity_data == lief.ELF.Header.ELF_DATA.MSB else "little"
    arch = _normalize_enum(header.machine_type, _ELF_ARCH_MAP)
    if arch == "riscv":
        arch = "riscv64" if bitness == _BITS_64 else "riscv32"

    file_type = _elf_file_type(binary)
    soname, rpath, runpath, unsafe_rpath = _elf_dynamic_metadata(binary)

    stripped = not any(sec.type == lief.ELF.Section.TYPE.SYMTAB for sec in binary.sections)
    sym_names = [
        sym.name.split("@", 1)[0]
        for sym in binary.symbols
        if isinstance(sym.name, str) and sym.name
    ]
    relro = _elf_relro(binary)
    has_symbols = bool(sym_names) or relro is not None or not stripped
    stack_canary: bool | None = (
        any(name in _CANARY_SYMBOLS for name in sym_names) if has_symbols else None
    )
    fortify: bool | None = (
        any(name.endswith("_chk") and name not in _CANARY_SYMBOLS for name in sym_names)
        if has_symbols
        else None
    )

    raw_libs = [str(lib) for lib in binary.libraries]
    libs, libs_truncated = _dedupe_capped(raw_libs, MAX_LIBRARIES)
    return {
        "index": 0,
        "format": "elf",
        "arch": arch,
        "bitness": bitness,
        "endianness": endianness,
        "file_type": file_type,
        "soname": soname,
        "libraries": libs,
        "libraries_truncated": libs_truncated,
        "stripped": stripped,
        "signed": False,
        "hardening": {
            "pie": bool(binary.is_pie) if file_type == "executable" else None,
            "nx": bool(binary.has_nx),
            "relro": relro,
            "stack_canary": stack_canary,
            "fortify": fortify,
            "rpath": rpath,
            "runpath": runpath,
            "unsafe_rpath": unsafe_rpath,
        },
    }, raw_libs


def _pe_slice(binary: lief.PE.Binary) -> tuple[dict[str, Any], list[str]]:
    opt = binary.optional_header
    bitness = _BITS_64 if opt.magic == lief.PE.PE_TYPE.PE32_PLUS else _BITS_32
    arch = _normalize_enum(binary.header.machine, _PE_ARCH_MAP)
    is_dll = binary.header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL)
    file_type = "dll" if is_dll else "executable"
    dll_chars = int(opt.dll_characteristics)
    dynamic_base = bool(dll_chars & _PE_DYNAMIC_BASE)
    high_entropy_va: bool | None = (
        bool(dll_chars & _PE_HIGH_ENTROPY_VA) if bitness == _BITS_64 else None
    )
    nx_compat = bool(dll_chars & _PE_NX_COMPAT)
    cfg = bool(dll_chars & _PE_GUARD_CF)
    signed = bool(binary.has_signatures)
    stripped = binary.header.numberof_symbols == 0 and not binary.has_debug
    raw_libs = [str(lib) for lib in binary.libraries]
    libs, libs_truncated = _dedupe_capped(raw_libs, MAX_LIBRARIES)
    return {
        "index": 0,
        "format": "pe",
        "arch": arch,
        "bitness": bitness,
        "endianness": "little",
        "file_type": file_type,
        "soname": None,
        "libraries": libs,
        "libraries_truncated": libs_truncated,
        "stripped": stripped,
        "signed": signed,
        "hardening": {
            "dynamic_base": dynamic_base,
            "high_entropy_va": high_entropy_va,
            "nx_compat": nx_compat,
            "cfg": cfg,
            "signed": signed,
        },
    }, raw_libs


def _macho_slice(binary: lief.MachO.Binary, index: int) -> tuple[dict[str, Any], list[str]]:
    header = binary.header
    bitness = 64 if header.is_64bit else 32
    arch = _normalize_enum(header.cpu_type, _MACHO_ARCH_MAP)
    ftype = header.file_type
    if ftype == lief.MachO.Header.FILE_TYPE.EXECUTE:
        file_type = "executable"
    elif ftype == lief.MachO.Header.FILE_TYPE.DYLIB:
        file_type = "dylib"
    elif ftype == lief.MachO.Header.FILE_TYPE.BUNDLE:
        file_type = "bundle"
    elif ftype == lief.MachO.Header.FILE_TYPE.OBJECT:
        file_type = "object"
    else:
        file_type = "unknown"

    signed = bool(binary.has_code_signature)
    hardened_runtime = False
    get_task_allow = False
    if signed and binary.code_signature is not None:
        blob = bytes(binary.code_signature.content)
        hardened_runtime, ent = ipa_common.parse_macho_code_signature(blob)
        if isinstance(ent, dict):
            get_task_allow = bool(
                ent.get("get-task-allow") or ent.get("com.apple.security.get-task-allow")
            )
    crypt_id, _crypt_off, _crypt_sz = ipa_common.macho_encryption_info(binary)

    stripped = not any(not sym.is_external for sym in binary.symbols)
    raw_libs = [str(lib.name) for lib in binary.libraries]
    libs, libs_truncated = _dedupe_capped(raw_libs, MAX_LIBRARIES)
    endianness = (
        "big"
        if header.magic in {lief.MachO.MACHO_TYPES.CIGAM, lief.MachO.MACHO_TYPES.CIGAM_64}
        else "little"
    )
    return {
        "index": index,
        "format": "macho",
        "arch": arch,
        "bitness": bitness,
        "endianness": endianness,
        "file_type": file_type,
        "soname": None,
        "libraries": libs,
        "libraries_truncated": libs_truncated,
        "stripped": stripped,
        "signed": signed,
        "hardening": {
            "pie": bool(binary.is_pie) if file_type == "executable" else None,
            "signed": signed,
            "hardened_runtime": hardened_runtime,
            "get_task_allow": get_task_allow,
            "crypt_id": crypt_id,
        },
    }, raw_libs


def _parse_slices(
    path: Path, fmt: str
) -> tuple[str, list[dict[str, Any]], list[tuple[str | None, list[str]]]]:
    if fmt == "elf":
        parsed = lief.ELF.parse(str(path))
        if parsed is None:
            raise BinaryRejected("corrupt_binary")
        sl, raw_libs = _elf_slice(parsed)
        return "elf", [sl], [(sl.get("soname"), raw_libs)]
    if fmt == "pe":
        parsed = lief.PE.parse(str(path))
        if parsed is None:
            raise BinaryRejected("corrupt_binary")
        sl, raw_libs = _pe_slice(parsed)
        return "pe", [sl], [(None, raw_libs)]
    fat = lief.MachO.parse(str(path))
    if fat is None or fat.size == 0:
        raise BinaryRejected("corrupt_binary")
    if fat.size > MAX_FAT_ARCHS:
        raise BinaryRejected("too_many_slices")
    parsed_slices = [_macho_slice(binary, index) for index, binary in enumerate(fat)]
    slices = [sl for sl, _ in parsed_slices]
    slice_libs: list[tuple[str | None, list[str]]] = [(None, libs) for _, libs in parsed_slices]
    top_format = "macho_fat" if fmt == "macho_fat" or len(slices) > 1 else "macho"
    return top_format, slices, slice_libs


def _extract_apk_lib_to_scratch(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, scratch_dir: str
) -> Path:
    fd, raw_path = tempfile.mkstemp(prefix="apk-lib-", suffix=".so", dir=scratch_dir)
    tmp_path = Path(raw_path)
    total = 0
    try:
        with os.fdopen(fd, "wb") as out, zf.open(info, "r") as entry:
            while chunk := entry.read(65536):
                total += len(chunk)
                if total > MAX_APK_LIB_BYTES:
                    raise BinaryRejected("input_too_large")
                if total > MAX_RATIO_CHECK_BYTES:
                    compressed = max(1, info.compress_size)
                    if total / compressed > MAX_COMPRESSION_RATIO:
                        raise BinaryRejected("ratio_cap")
                out.write(chunk)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path


def _collect_apk_lib_candidates(
    zf: zipfile.ZipFile,
) -> list[tuple[str, str, zipfile.ZipInfo]]:
    candidates: list[tuple[str, str, zipfile.ZipInfo]] = []
    for info in zf.infolist():
        if info.is_dir():
            continue
        match = _APK_LIB_RE.fullmatch(info.filename)
        if match is None:
            continue
        abi, lib_name = match.group(1), match.group(2)
        if abi in {".", ".."} or lib_name in {".", ".."}:
            continue
        if (info.external_attr >> 16) & 0o170000 == _ZIP_SYMLINK_MODE:
            raise BinaryRejected("corrupt_binary")
        if info.flag_bits & _ZIP_ENCRYPTED_FLAG:
            raise BinaryRejected("corrupt_binary")
        if info.file_size > MAX_APK_LIB_BYTES:
            raise BinaryRejected("input_too_large")
        if (
            info.file_size > MAX_RATIO_CHECK_BYTES
            and info.file_size / max(1, info.compress_size) > MAX_COMPRESSION_RATIO
        ):
            raise BinaryRejected("ratio_cap")
        candidates.append((abi, lib_name, info))
    candidates.sort(key=lambda item: (item[0], item[1]))
    return candidates[:MAX_APK_NATIVE_LIBS]


def _analyze_apk_native_libs(
    path: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, str | None]]]:
    try:
        with open(path, "rb", opener=_open_no_follow) as source, zipfile.ZipFile(source, "r") as zf:
            candidates = _collect_apk_lib_candidates(zf)
            scratch_dir = os.environ.get("TMPDIR", "/scratch")
            slices: list[dict[str, Any]] = []
            slice_libs: list[tuple[str | None, list[str]]] = []
            embedded_all: list[dict[str, str | None]] = []
            total_bytes = 0

            for abi, _lib_name, info in candidates:
                if total_bytes + info.file_size > MAX_APK_TOTAL_LIB_BYTES:
                    break
                tmp_path = _extract_apk_lib_to_scratch(zf, info, scratch_dir)
                try:
                    total_bytes += tmp_path.stat().st_size
                    with tmp_path.open("rb") as fh:
                        if fh.read(4) != _ELF_MAGIC:
                            continue
                    parsed = lief.ELF.parse(str(tmp_path))
                    if parsed is None:
                        raise BinaryRejected("corrupt_binary")
                    sl, raw_libs = _elf_slice(parsed)
                    sl["index"] = len(slices)
                    sl["abi"] = _sanitize_str(abi, 64)
                    sl["path"] = _sanitize_str(info.filename, MAX_STRING_LEN)
                    slices.append(sl)
                    slice_libs.append((sl.get("soname"), raw_libs))
                    with contextlib.suppress(signatures.ScanLimitExceeded):
                        embedded_all.extend(signatures.extract_components_from_file(tmp_path))
                finally:
                    tmp_path.unlink(missing_ok=True)
    except zipfile.BadZipFile as exc:
        raise BinaryRejected("corrupt_binary") from exc

    imported = signatures.extract_components_from_libraries(slice_libs)
    components = signatures.merge_components(embedded_all, imported)
    return slices, components


def _extract_ipa_binary_to_scratch(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, scratch_dir: str
) -> Path:
    ipa_common.check_zip_entry_bounds(info, MAX_IPA_BIN_BYTES)
    fd, raw_path = tempfile.mkstemp(prefix="ipa-bin-", dir=scratch_dir)
    tmp_path = Path(raw_path)
    total = 0
    try:
        with os.fdopen(fd, "wb") as out, zf.open(info, "r") as entry:
            while chunk := entry.read(65536):
                total += len(chunk)
                if total > MAX_IPA_BIN_BYTES:
                    raise BinaryRejected("input_too_large")
                if total > MAX_RATIO_CHECK_BYTES:
                    compressed = max(1, info.compress_size)
                    if total / compressed > MAX_COMPRESSION_RATIO:
                        raise BinaryRejected("ratio_cap")
                out.write(chunk)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path


def _read_plist_best_effort(zf: zipfile.ZipFile, info: zipfile.ZipInfo | None) -> dict[str, Any]:
    if info is None or info.file_size == 0:
        return {}
    try:
        raw = ipa_common.read_bounded_zip_entry(zf, info, ipa_common.MAX_PLIST_BYTES)
        return ipa_common.parse_plist_bytes(raw)
    except (BinaryRejected, ipa_common.BinaryRejected):
        return {}


_MIN_FRAMEWORK_PARTS = 2


def _parse_ipa_macho_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    scratch_dir: str,
    *,
    slices: list[dict[str, Any]],
    slice_libs: list[tuple[str | None, list[str]]],
    embedded_all: list[dict[str, str | None]],
) -> int:
    try:
        tmp_path = _extract_ipa_binary_to_scratch(zf, info, scratch_dir)
    except ipa_common.BinaryRejected as exc:
        raise BinaryRejected(exc.reason) from exc
    try:
        size = tmp_path.stat().st_size
        with tmp_path.open("rb") as fh:
            magic = fh.read(4)
        if magic not in _MACHO_MAGICS and magic not in _FAT_MAGICS:
            return size
        fat = lief.MachO.parse(str(tmp_path))
        if fat is None or fat.size == 0:
            raise BinaryRejected("corrupt_binary")
        if fat.size > MAX_FAT_ARCHS:
            raise BinaryRejected("too_many_slices")
        entry_encrypted = False
        for binary in fat:
            if len(slices) >= MAX_TOTAL_SLICES:
                break
            sl, raw_libs = _macho_slice(binary, len(slices))
            sl["path"] = _sanitize_str(info.filename, MAX_STRING_LEN)
            slices.append(sl)
            slice_libs.append((None, raw_libs))
            if int(sl["hardening"].get("crypt_id") or 0) != 0:
                entry_encrypted = True
        if not entry_encrypted:
            with contextlib.suppress(signatures.ScanLimitExceeded):
                embedded_all.extend(signatures.extract_components_from_file(tmp_path))
        return size
    finally:
        tmp_path.unlink(missing_ok=True)


def _collect_ipa_candidates(
    zf: zipfile.ZipFile, app_dir: str
) -> tuple[list[zipfile.ZipInfo], list[dict[str, str | None]]]:
    by_name = {info.filename: info for info in zf.infolist() if not info.is_dir()}
    app_stem = app_dir.rsplit("/", 1)[-1].removesuffix(".app")
    app_plist = _read_plist_best_effort(zf, by_name.get(f"{app_dir}/Info.plist"))
    main_exec = (
        ipa_common.sanitize_optional(app_plist.get("CFBundleExecutable"), MAX_STRING_LEN)
        or app_stem
    )
    candidates: list[zipfile.ZipInfo] = []
    seen_paths: set[str] = set()
    main_info = by_name.get(f"{app_dir}/{main_exec}")
    if main_info is not None:
        candidates.append(main_info)
        seen_paths.add(main_info.filename)

    fw_prefix = f"{app_dir}/Frameworks/"
    fw_dirs: set[str] = set()
    dylibs: list[zipfile.ZipInfo] = []
    for info in zf.infolist():
        if info.is_dir() or not info.filename.startswith(fw_prefix):
            continue
        rel = info.filename[len(fw_prefix) :]
        parts = rel.split("/")
        if len(parts) == 1 and parts[0].endswith(".dylib"):
            dylibs.append(info)
        elif len(parts) >= _MIN_FRAMEWORK_PARTS and parts[0].endswith(".framework"):
            fw_dirs.add(parts[0])

    framework_records: list[dict[str, str | None]] = []
    for fw_dir in sorted(fw_dirs):
        fw_name = fw_dir[: -len(".framework")]
        if not fw_name:
            continue
        plist_path = f"{fw_prefix}{fw_dir}/Info.plist"
        fw_plist = _read_plist_best_effort(zf, by_name.get(plist_path))
        fw_exec = (
            ipa_common.sanitize_optional(fw_plist.get("CFBundleExecutable"), MAX_STRING_LEN)
            or fw_name
        )
        fw_info = by_name.get(f"{fw_prefix}{fw_dir}/{fw_exec}")
        if fw_info is not None and fw_info.filename not in seen_paths:
            candidates.append(fw_info)
            seen_paths.add(fw_info.filename)
        framework_records.append(
            {
                "name": fw_name,
                "bundle_id": ipa_common.sanitize_optional(
                    fw_plist.get("CFBundleIdentifier"), MAX_STRING_LEN
                ),
                "short_version": ipa_common.sanitize_optional(
                    fw_plist.get("CFBundleShortVersionString"), 64
                ),
                "version": ipa_common.sanitize_optional(fw_plist.get("CFBundleVersion"), 64),
                "evidence": f"Frameworks/{fw_dir}/Info.plist",
            }
        )
    for dylib in sorted(dylibs, key=lambda item: item.filename):
        if dylib.filename not in seen_paths:
            candidates.append(dylib)
            seen_paths.add(dylib.filename)
    return candidates, framework_records


def _analyze_ipa_binaries(
    path: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, str | None]]]:
    try:
        with open(path, "rb", opener=_open_no_follow) as source, zipfile.ZipFile(source, "r") as zf:
            if len(zf.infolist()) > MAX_CD_ENTRIES:
                raise BinaryRejected("unsupported_format")
            try:
                app_dir = ipa_common.find_app_bundle(zf)
            except ipa_common.BinaryRejected as exc:
                raise BinaryRejected(exc.reason) from exc

            candidates, framework_records = _collect_ipa_candidates(zf, app_dir)
            scratch_dir = os.environ.get("TMPDIR", "/scratch")
            slices: list[dict[str, Any]] = []
            slice_libs: list[tuple[str | None, list[str]]] = []
            embedded_all: list[dict[str, str | None]] = []
            total_bytes = 0

            for info in candidates[:MAX_IPA_BINARIES]:
                if len(slices) >= MAX_TOTAL_SLICES:
                    break
                if total_bytes + info.file_size > MAX_IPA_TOTAL_BIN_BYTES:
                    break
                total_bytes += _parse_ipa_macho_entry(
                    zf,
                    info,
                    scratch_dir,
                    slices=slices,
                    slice_libs=slice_libs,
                    embedded_all=embedded_all,
                )
    except zipfile.BadZipFile as exc:
        raise BinaryRejected("corrupt_binary") from exc

    imported = signatures.extract_components_from_libraries(slice_libs)
    fw_components = signatures.extract_components_from_frameworks(framework_records)
    components = signatures.merge_components((*embedded_all, *fw_components), imported)
    return slices, components


def analyze_binary(path: Path) -> dict[str, Any]:
    """Analyze a single binary file statically using LIEF. Raises `BinaryRejected` or `OSError`."""
    fmt = _sniff_format(path)
    if fmt == "ipa":
        slices, components = _analyze_ipa_binaries(path)
        return {
            "version": VERSION,
            "status": "ok",
            "format": "ipa",
            "slices": slices,
            "components": components,
        }
    if fmt == "apk":
        slices, components = _analyze_apk_native_libs(path)
        return {
            "version": VERSION,
            "status": "ok",
            "format": "apk",
            "slices": slices,
            "components": components,
        }
    top_format, slices, slice_libs = _parse_slices(path, fmt)
    imported = signatures.extract_components_from_libraries(slice_libs)
    try:
        embedded = signatures.extract_components_from_file(path)
    except signatures.ScanLimitExceeded as exc:
        raise BinaryRejected("input_too_large") from exc
    components = signatures.merge_components(embedded, imported)
    return {
        "version": VERSION,
        "status": "ok",
        "format": top_format,
        "slices": slices,
        "components": components,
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
        result = analyze_binary(args.file)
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
