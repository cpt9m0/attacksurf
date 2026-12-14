"""Bounded, stdlib-only string extraction from native and mobile binaries (#103).

Runs inside the isolated `gitleaks` sandbox image. Never executes, emulates, or decrypts the
input; opens only regular files without following symlinks and bounds all allocations.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import stat
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO
from xml.parsers.expat import ExpatError

from attacksurf.sandbox_tools.detect import BinaryRejected, detect_binary

MAX_INPUT_BYTES = 512 * 1024 * 1024
MIN_STRING_LEN = 4
MAX_SINGLE_STRING_CHARS = 4096
CHUNK_BYTES = 1024 * 1024
_CARRY_OVERLAP_BYTES = 512

MAX_SECTIONS = 128
MAX_SECTION_HEADERS = 4096
MAX_SECTION_READ_BYTES = 16 * 1024 * 1024
MAX_SECTION_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_DECODED_POOL_BYTES = MAX_SECTION_OUTPUT_BYTES * 2
MAX_TOTAL_READ_BYTES = 64 * 1024 * 1024
MAX_TOTAL_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_SHSTRTAB_BYTES = 2 * 1024 * 1024

MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024
MAX_CONFIG_ENTRY_BYTES = 2 * 1024 * 1024
MAX_COMPRESSION_RATIO = 100
_RATIO_CHECK_MIN_BYTES = 1024 * 1024
MAX_DEX_FILES = 32
MAX_DEX_STRINGS = 200_000
MAX_BUNDLE_FILES = 256
MAX_STRUCT_DEPTH = 32
MAX_STRUCT_NODES = 50_000
_MAX_MACHO_LOAD_COMMANDS = 4096
_MAX_MACHO_COMMAND_BYTES = 4 * 1024 * 1024
_MAX_STRING_POOL_STRINGS = 250_000
_MAX_ARSC_ENTRIES = 100_000
_ELF_CLASS_64 = 2
_ELF_DATA_LSB = 1
_ELF32_EHDR_BYTES = 52
_ELF64_EHDR_BYTES = 64
_ELF32_SHDR_BYTES = 40
_ELF64_SHDR_BYTES = 64
_ELF_MAX_SHENTSIZE = 256
_PE_MIN_HEADER_BYTES = 64
_PE_COFF_BYTES = 24
_PE_SEC_HDR_BYTES = 40
_MACHO_HDR32_BYTES = 28
_MACHO_HDR64_BYTES = 32
_DEX_MIN_HEADER_BYTES = 112
_DEX_MAGIC_BYTES = 8
_DEX_ENDIAN_TAG = 0x12345678
_RES_CHUNK_HDR_BYTES = 8
_RES_STRING_POOL_HDR_BYTES = 28
_RES_TABLE_HDR_BYTES = 12
_RES_PKG_MIN_HDR_BYTES = 284
_RES_TYPE_MIN_HDR_BYTES = 20
_RES_ENTRY_MIN_BYTES = 16

_ASCII_RE = re.compile(rb"[\x20-\x7e\t\r\n]{4,}")
_ASCII_TAIL_RE = re.compile(rb"[\x20-\x7e\t\r\n]+$")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00){4,}")
_UTF16LE_TAIL_RE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00)*[\x20-\x7e\t\r\n]?$")

_DEX_FILE_RE = re.compile(r"^classes\d*\.dex$")
_VALUES_XML_RE = re.compile(r"^res/values(?:-[^/]+)?/strings\.xml$")
_IPA_BUNDLE_FILE_RE = re.compile(r"^Payload/[^/]+\.app/.+\.(?:plist|json)$", re.IGNORECASE)
_JVM_CLASS_DESC_RE = re.compile(r"^\[*L[A-Za-z0-9_/$]+;$")
_JVM_METHOD_DESC_RE = re.compile(r"^\([^)]*\)(?:\[*[BCDFIJSZV]|\[*L[A-Za-z0-9_/$]+;)$")

# ELF constants
_ELF_SKIP_TYPES = frozenset({0, 2, 4, 5, 8, 9, 11, 0x6FFFFFF6})
_ELF_PRIORITY_PREFIXES = (".rodata", ".data", ".comment")
_PE_PRIORITY_NAMES = frozenset({".rdata", ".data", ".rsrc", ".rodata"})
_MACHO_PRIORITY_SECTIONS = frozenset(
    {
        "__TEXT,__cstring",
        "__DATA,__cfstring",
        "__TEXT,__ustring",
        "__TEXT,__const",
        "__DATA,__const",
        "__DATA,__data",
    }
)
_FAT_HEADER = struct.Struct(">2L")
_FAT_ARCH_32 = struct.Struct(">5L")
_FAT_ARCH_64 = struct.Struct(">2L2QL4x")
_MACHO_32_MAGICS = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"}
_MACHO_64_MAGICS = {b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
_MACHO_BIG_MAGICS = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"}
_LC_SEGMENT = 0x1
_LC_SEGMENT_64 = 0x19

# Android binary resources constants
_RES_STRING_POOL_TYPE = 0x0001
_RES_TABLE_TYPE = 0x0002
_RES_XML_TYPE = 0x0003
_RES_TABLE_PACKAGE_TYPE = 0x0200
_RES_TABLE_TYPE_TYPE = 0x0201
_RES_STRING_POOL_UTF8_FLAG = 1 << 8
_RES_VALUE_TYPE_STRING = 0x03
_RES_NO_ENTRY = 0xFFFFFFFF

_ZIP_SYMLINK_MODE = 0o120000
_ZIP_ENCRYPTED_FLAG = 0x1
_MAX_SANITIZED_LABEL_CHARS = 128

_DETECT_REASON_MAP = {
    "unknown_format": "unsupported_format",
    "not_apk_or_ipa": "unsupported_format",
    "ambiguous_zip": "unsupported_format",
    "zip_too_large": "unsupported_format",
    "truncated": "corrupt_binary",
    "bad_header": "corrupt_binary",
    "no_zip_end": "corrupt_binary",
}


class BinaryStringRejected(Exception):
    """Input binary could not be safely extracted; `reason` is a fixed contract code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ExtractedSource:
    """Metadata for one extracted text file inside `/scratch/extracted`."""

    file_name: str
    source: str
    encoding: str
    in_config: bool
    bytes_written: int
    truncated: bool


@dataclass(frozen=True)
class ExtractionResult:
    """Summary and manifest of all extracted string files for one binary."""

    format: str
    sources: tuple[ExtractedSource, ...]
    total_bytes: int
    truncated: bool


@dataclass(frozen=True)
class _SectionSpec:
    label: str
    offset: int
    size: int
    priority: int


def _open_no_follow(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def _read_exact(source: BinaryIO, offset: int, size: int) -> bytes:
    source.seek(offset)
    data = source.read(size)
    if len(data) != size:
        raise BinaryStringRejected("corrupt_binary")
    return data


def _read_bounded(source: BinaryIO, offset: int, size: int) -> bytes:
    if offset < 0 or size <= 0:
        return b""
    source.seek(offset)
    return source.read(size)


def _clean_label(value: str, fallback: str = "section") -> str:
    cleaned = "".join(ch for ch in value if ch.isprintable())
    cleaned = cleaned.strip().replace("\x00", "")
    if not cleaned:
        return fallback
    return cleaned[:_MAX_SANITIZED_LABEL_CHARS]


class _OutputWriter:
    """Writes extracted strings into opaque `sNNNN.txt` files under `dest_dir`."""

    def __init__(self, dest_dir: Path) -> None:
        self.dest_dir = dest_dir
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        self.sources: list[ExtractedSource] = []
        self.total_bytes = 0
        self.truncated = False
        self._next_index = 0

    @property
    def remaining_total_bytes(self) -> int:
        return max(0, MAX_TOTAL_OUTPUT_BYTES - self.total_bytes)

    def open_sink(
        self, source_label: str, encoding: str, *, in_config: bool
    ) -> _SectionSink | None:
        if self.remaining_total_bytes == 0:
            self.truncated = True
            return None
        file_name = f"s{self._next_index:04d}.txt"
        self._next_index += 1
        return _SectionSink(
            writer=self,
            file_name=file_name,
            path=self.dest_dir / file_name,
            source=source_label,
            encoding=encoding,
            in_config=in_config,
        )

    def write_lines(
        self, source_label: str, encoding: str, lines: Iterable[str], *, in_config: bool
    ) -> None:
        sink = self.open_sink(source_label, encoding, in_config=in_config)
        if sink is None:
            return
        try:
            for line in lines:
                if not sink.write_line(line):
                    break
        finally:
            sink.finish()


class _SectionSink:
    """Per-source bounded UTF-8 file writer; drops empty files cleanly."""

    def __init__(
        self,
        *,
        writer: _OutputWriter,
        file_name: str,
        path: Path,
        source: str,
        encoding: str,
        in_config: bool,
    ) -> None:
        self._writer = writer
        self._file_name = file_name
        self._path = path
        self._source = source
        self._encoding = encoding
        self._in_config = in_config
        self._handle: Any = None
        self.bytes_written = 0
        self.truncated = False

    def write_line(self, text: str) -> bool:
        cleaned = _clean_line(text)
        if len(cleaned) < MIN_STRING_LEN:
            return True
        if len(cleaned) > MAX_SINGLE_STRING_CHARS:
            cleaned = cleaned[:MAX_SINGLE_STRING_CHARS]
        encoded = (cleaned + "\n").encode("utf-8", errors="replace")
        remaining = min(
            MAX_SECTION_OUTPUT_BYTES - self.bytes_written,
            self._writer.remaining_total_bytes,
        )
        if remaining <= 0:
            self.truncated = True
            self._writer.truncated = True
            return False
        if len(encoded) > remaining:
            self.truncated = True
            self._writer.truncated = True
            return False
        if self._handle is None:
            self._handle = self._path.open("wb")
        self._handle.write(encoded)
        self.bytes_written += len(encoded)
        self._writer.total_bytes += len(encoded)
        return True

    def finish(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        if self.bytes_written > 0:
            self._writer.sources.append(
                ExtractedSource(
                    file_name=self._file_name,
                    source=self._source,
                    encoding=self._encoding,
                    in_config=self._in_config,
                    bytes_written=self.bytes_written,
                    truncated=self.truncated,
                )
            )
        elif self._path.exists():
            self._path.unlink()


def _clean_line(text: str) -> str:
    # Keep printable ASCII/Unicode and horizontal tabs; normalize embedded newlines so each
    # extracted entry stays self-contained unless preserved as escaped spaces.
    return "".join(ch if ch in {"\t", "\n"} or ch.isprintable() else " " for ch in text)


def _elf_sections(source: BinaryIO, file_size: int) -> list[_SectionSpec]:
    ident = _read_exact(source, 0, 16)
    is_64 = ident[4] == _ELF_CLASS_64
    order = "<" if ident[5] == _ELF_DATA_LSB else ">"
    ehdr_size = _ELF64_EHDR_BYTES if is_64 else _ELF32_EHDR_BYTES
    if file_size < ehdr_size:
        return [_SectionSpec("raw", 0, file_size, 1)]
    ehdr = _read_exact(source, 0, ehdr_size)
    if is_64:
        e_shoff = struct.unpack_from(order + "Q", ehdr, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(order + "3H", ehdr, 58)
        shdr_fmt = order + "IIQQQQIIQQ"
        min_shentsize = _ELF64_SHDR_BYTES
    else:
        e_shoff = struct.unpack_from(order + "I", ehdr, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(order + "3H", ehdr, 46)
        shdr_fmt = order + "10I"
        min_shentsize = _ELF32_SHDR_BYTES
    if (
        e_shoff == 0
        or e_shnum == 0
        or e_shentsize < min_shentsize
        or e_shentsize > _ELF_MAX_SHENTSIZE
        or e_shnum > MAX_SECTION_HEADERS
        or e_shoff + e_shnum * e_shentsize > file_size
    ):
        return [_SectionSpec("raw", 0, file_size, 1)]

    shdr_struct = struct.Struct(shdr_fmt)
    table = _read_exact(source, e_shoff, e_shnum * e_shentsize)
    parsed_headers = [shdr_struct.unpack_from(table, idx * e_shentsize) for idx in range(e_shnum)]

    shstrtab = b""
    if 0 <= e_shstrndx < len(parsed_headers):
        _, _, _, _, str_off, str_size, *_ = parsed_headers[e_shstrndx]
        if 0 < str_size <= MAX_SHSTRTAB_BYTES and str_off + str_size <= file_size:
            shstrtab = _read_bounded(source, str_off, str_size)

    sections: list[_SectionSpec] = []
    for idx, fields in enumerate(parsed_headers):
        sh_name, sh_type, _, _, sh_offset, sh_size, *_ = fields
        if sh_type in _ELF_SKIP_TYPES or sh_size <= 0 or sh_offset <= 0 or sh_offset >= file_size:
            continue
        name = _cstr_at(shstrtab, sh_name) or f"section_{idx}"
        if name == ".shstrtab" or name.startswith(".note."):
            continue
        clamped = min(sh_size, file_size - sh_offset)
        priority = 0 if name.startswith(_ELF_PRIORITY_PREFIXES) else 1
        sections.append(_SectionSpec(_clean_label(name), sh_offset, clamped, priority))
    return sections or [_SectionSpec("raw", 0, file_size, 1)]


def _cstr_at(blob: bytes, offset: int) -> str:
    if not blob or offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = min(len(blob), offset + _MAX_SANITIZED_LABEL_CHARS)
    return blob[offset:end].decode("utf-8", errors="replace")


def _pe_sections(source: BinaryIO, file_size: int) -> list[_SectionSpec]:
    if file_size < _PE_MIN_HEADER_BYTES:
        return [_SectionSpec("raw", 0, file_size, 1)]
    (lfanew,) = struct.unpack_from("<L", _read_exact(source, 0, _PE_MIN_HEADER_BYTES), 60)
    if lfanew + _PE_COFF_BYTES > file_size:
        return [_SectionSpec("raw", 0, file_size, 1)]
    sig, _, num_sections, _, _, _, opt_size, _ = struct.unpack_from(
        "<4sHHIIIHH", _read_exact(source, lfanew, _PE_COFF_BYTES)
    )
    if sig != b"PE\x00\x00" or num_sections == 0 or num_sections > MAX_SECTION_HEADERS:
        return [_SectionSpec("raw", 0, file_size, 1)]
    sec_off = lfanew + _PE_COFF_BYTES + opt_size
    if sec_off + num_sections * _PE_SEC_HDR_BYTES > file_size:
        return [_SectionSpec("raw", 0, file_size, 1)]
    table = _read_exact(source, sec_off, num_sections * _PE_SEC_HDR_BYTES)
    sec_struct = struct.Struct("<8s6I2HI")
    sections: list[_SectionSpec] = []
    for idx in range(num_sections):
        raw_name, _, _, raw_size, raw_ptr, *_ = sec_struct.unpack_from(
            table, idx * _PE_SEC_HDR_BYTES
        )
        if raw_ptr <= 0 or raw_size <= 0 or raw_ptr >= file_size:
            continue
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        label = _clean_label(name, f"section_{idx}")
        clamped = min(raw_size, file_size - raw_ptr)
        priority = 0 if label.lower() in _PE_PRIORITY_NAMES else 1
        sections.append(_SectionSpec(label, raw_ptr, clamped, priority))
    return sections or [_SectionSpec("raw", 0, file_size, 1)]


def _macho_slice_sections(
    source: BinaryIO, slice_offset: int, slice_size: int, prefix: str
) -> list[_SectionSpec]:
    if slice_size < _MACHO_HDR32_BYTES or slice_offset + slice_size < slice_offset:
        return []
    magic = _read_bounded(source, slice_offset, 4)
    if magic in _MACHO_32_MAGICS:
        is_64, hdr_size = False, _MACHO_HDR32_BYTES
    elif magic in _MACHO_64_MAGICS:
        is_64, hdr_size = True, _MACHO_HDR64_BYTES
    else:
        return []
    if slice_size < hdr_size:
        return []
    order = ">" if magic in _MACHO_BIG_MAGICS else "<"
    hdr = _read_bounded(source, slice_offset, hdr_size)
    if len(hdr) < hdr_size:
        return []
    _, _, _, ncmds, sizeofcmds, _ = struct.unpack_from(order + "6I", hdr, 4)
    if ncmds == 0 or sizeofcmds == 0 or sizeofcmds > _MAX_MACHO_COMMAND_BYTES:
        return []
    cmds = _read_bounded(source, slice_offset + hdr_size, min(sizeofcmds, slice_size - hdr_size))
    return _parse_macho_commands(
        cmds,
        order=order,
        is_64=is_64,
        ncmds=min(ncmds, _MAX_MACHO_LOAD_COMMANDS),
        slice_offset=slice_offset,
        slice_size=slice_size,
        prefix=prefix,
    )


def _parse_macho_commands(
    cmds: bytes,
    *,
    order: str,
    is_64: bool,
    ncmds: int,
    slice_offset: int,
    slice_size: int,
    prefix: str,
) -> list[_SectionSpec]:
    lc_struct = struct.Struct(order + "2I")
    target_cmd = _LC_SEGMENT_64 if is_64 else _LC_SEGMENT
    seg_struct = struct.Struct(order + ("2I16s4Q4I" if is_64 else "2I16s4I4i"))
    sect_struct = struct.Struct(order + ("16s16s2Q8I" if is_64 else "16s16s9I"))
    sections: list[_SectionSpec] = []
    pos = 0
    for _ in range(ncmds):
        if pos + lc_struct.size > len(cmds):
            break
        cmd, cmdsize = lc_struct.unpack_from(cmds, pos)
        if cmdsize < lc_struct.size or pos + cmdsize > len(cmds):
            break
        if cmd == target_cmd and cmdsize >= seg_struct.size:
            _, _, segname, _, _, _, _, _, _, nsects, _ = seg_struct.unpack_from(cmds, pos)
            seg_label = segname.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            sec_pos = pos + seg_struct.size
            for _ in range(min(nsects, MAX_SECTION_HEADERS)):
                if sec_pos + sect_struct.size > pos + cmdsize:
                    break
                sectname, _, _, size, offset, *_ = sect_struct.unpack_from(cmds, sec_pos)
                sec_pos += sect_struct.size
                if offset <= 0 or size <= 0 or offset >= slice_size:
                    continue
                sec_label = sectname.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                pair = f"{seg_label},{sec_label}"
                label = _clean_label(f"{prefix}{pair}")
                clamped = min(size, slice_size - offset)
                priority = 0 if pair in _MACHO_PRIORITY_SECTIONS else 1
                sections.append(_SectionSpec(label, slice_offset + offset, clamped, priority))
        pos += cmdsize
    return sections


def _macho_sections(source: BinaryIO, file_size: int, fmt: str) -> list[_SectionSpec]:
    if fmt == "macho":
        sections = _macho_slice_sections(source, 0, file_size, "")
        return sections or [_SectionSpec("raw", 0, file_size, 1)]
    magic = _read_exact(source, 0, 4)
    arch_struct = _FAT_ARCH_64 if magic == b"\xca\xfe\xba\xbf" else _FAT_ARCH_32
    _, count = _FAT_HEADER.unpack(_read_exact(source, 0, _FAT_HEADER.size))
    table = _read_exact(source, _FAT_HEADER.size, count * arch_struct.size)
    sections: list[_SectionSpec] = []
    for idx in range(count):
        _, _, offset, size, _ = arch_struct.unpack_from(table, idx * arch_struct.size)
        if offset + size <= file_size:
            sections.extend(_macho_slice_sections(source, offset, size, f"slice:{idx}/"))
    return sections or [_SectionSpec("raw", 0, file_size, 1)]


def _extract_native_strings(
    source: BinaryIO, file_size: int, fmt: str, writer: _OutputWriter
) -> None:
    if fmt == "elf":
        sections = _elf_sections(source, file_size)
    elif fmt == "pe":
        sections = _pe_sections(source, file_size)
    else:
        sections = _macho_sections(source, file_size, fmt)

    ordered = sorted(sections, key=lambda sec: sec.priority)
    if len(ordered) > MAX_SECTIONS:
        ordered = ordered[:MAX_SECTIONS]
        writer.truncated = True

    remaining_read = MAX_TOTAL_READ_BYTES
    for sec in ordered:
        if remaining_read <= 0 or writer.remaining_total_bytes == 0:
            writer.truncated = True
            break
        read_budget = min(sec.size, MAX_SECTION_READ_BYTES, remaining_read)
        if read_budget < sec.size:
            writer.truncated = True
        remaining_read -= read_budget
        _scan_section_chunks(source, sec.label, sec.offset, read_budget, writer)


def _scan_section_chunks(
    source: BinaryIO,
    label: str,
    offset: int,
    read_budget: int,
    writer: _OutputWriter,
) -> None:
    ascii_sink = writer.open_sink(label, "ascii", in_config=False)
    utf16_sink = writer.open_sink(label, "utf-16le", in_config=False)
    if ascii_sink is None and utf16_sink is None:
        return
    try:
        source.seek(offset)
        remaining = read_budget
        ascii_carry = b""
        utf16_carry = b""
        ascii_open = ascii_sink is not None
        utf16_open = utf16_sink is not None

        while remaining > 0 and (ascii_open or utf16_open):
            chunk = source.read(min(CHUNK_BYTES, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            is_eof = remaining == 0

            if ascii_open and ascii_sink is not None:
                ascii_carry, ascii_open = _consume_ascii_chunk(
                    ascii_carry + chunk, is_eof=is_eof, sink=ascii_sink
                )
            if utf16_open and utf16_sink is not None:
                utf16_carry, utf16_open = _consume_utf16_chunk(
                    utf16_carry + chunk, is_eof=is_eof, sink=utf16_sink
                )
    finally:
        if ascii_sink is not None:
            ascii_sink.finish()
        if utf16_sink is not None:
            utf16_sink.finish()


def _consume_ascii_chunk(buf: bytes, *, is_eof: bool, sink: _SectionSink) -> tuple[bytes, bool]:
    if is_eof:
        body, carry = buf, b""
    else:
        tail_match = _ASCII_TAIL_RE.search(buf[-MAX_SINGLE_STRING_CHARS:])
        tail_len = len(tail_match.group(0)) if tail_match else 0
        if tail_len >= MAX_SINGLE_STRING_CHARS:
            split = max(0, len(buf) - _CARRY_OVERLAP_BYTES)
        else:
            split = len(buf) - tail_len
        body, carry = buf[:split], buf[split:]

    for match in _ASCII_RE.finditer(body):
        text = match.group(0).decode("ascii", errors="ignore")
        if not sink.write_line(text):
            return b"", False
    return carry, True


def _consume_utf16_chunk(buf: bytes, *, is_eof: bool, sink: _SectionSink) -> tuple[bytes, bool]:
    if is_eof:
        body, carry = buf, b""
    else:
        max_tail = 2 * MAX_SINGLE_STRING_CHARS
        tail_match = _UTF16LE_TAIL_RE.search(buf[-max_tail:])
        tail_len = len(tail_match.group(0)) if tail_match else 0
        if tail_len >= max_tail:
            split = max(0, len(buf) - _CARRY_OVERLAP_BYTES)
        else:
            split = len(buf) - tail_len
        body, carry = buf[:split], buf[split:]

    for match in _UTF16LE_RE.finditer(body):
        text = match.group(0).decode("utf-16-le", errors="ignore")
        if not sink.write_line(text):
            return b"", False
    return carry, True


def _is_safe_zip_member(info: zipfile.ZipInfo) -> bool:
    name = info.filename
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        return False
    mode = (info.external_attr >> 16) & 0o170000
    if mode == _ZIP_SYMLINK_MODE:
        return False
    return not any(part in {"", ".", ".."} for part in name.split("/"))


def _read_zip_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_bytes: int,
    remaining_total: int,
) -> bytes | None:
    """Safely read one ZIP entry in bounded chunks; returns None if skipped by size cap."""
    if info.is_dir():
        return None
    if not _is_safe_zip_member(info):
        raise BinaryStringRejected("corrupt_binary")
    if info.flag_bits & _ZIP_ENCRYPTED_FLAG:
        raise BinaryStringRejected("unsupported_format")
    if info.file_size > max_bytes or info.file_size > remaining_total:
        return None
    compressed = max(1, info.compress_size)
    if info.compress_size == 0 and info.file_size > 0 and info.compress_type != zipfile.ZIP_STORED:
        raise BinaryStringRejected("ratio_cap")
    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info, "r") as stream:
            while chunk := stream.read(65_536):
                total += len(chunk)
                if total > _RATIO_CHECK_MIN_BYTES and total > compressed * MAX_COMPRESSION_RATIO:
                    raise BinaryStringRejected("ratio_cap")
                if total > max_bytes or total > remaining_total:
                    return None
                chunks.append(chunk)
    except NotImplementedError as exc:
        raise BinaryStringRejected("unsupported_method") from exc
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError) as exc:
        raise BinaryStringRejected("corrupt_binary") from exc
    return b"".join(chunks)


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            return 0, len(data)
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
        shift += 7
    return value, pos


def _is_jvm_descriptor(text: str) -> bool:
    return bool(_JVM_CLASS_DESC_RE.fullmatch(text) or _JVM_METHOD_DESC_RE.fullmatch(text))


def _dex_strings(data: bytes) -> tuple[list[str], bool]:
    if len(data) < _DEX_MIN_HEADER_BYTES:
        return [], False
    magic = data[:_DEX_MAGIC_BYTES]
    if not (
        magic.startswith(b"dex\n") and magic.endswith(b"\x00") and len(magic) == _DEX_MAGIC_BYTES
    ):
        return [], False
    endian_tag = struct.unpack_from("<I", data, 40)[0]
    if endian_tag != _DEX_ENDIAN_TAG:
        return [], False
    string_ids_size, string_ids_off = struct.unpack_from("<2I", data, 56)
    if string_ids_size == 0 or string_ids_off + string_ids_size * 4 > len(data):
        return [], False
    truncated = string_ids_size > MAX_DEX_STRINGS
    count = min(string_ids_size, MAX_DEX_STRINGS)
    offsets = struct.unpack_from(f"<{count}I", data, string_ids_off)
    out: list[str] = []
    decoded_bytes = 0
    for off in offsets:
        if decoded_bytes >= MAX_DECODED_POOL_BYTES:
            truncated = True
            break
        if off >= len(data):
            continue
        _, str_start = _read_uleb128(data, off)
        end = data.find(b"\x00", str_start, min(len(data), str_start + MAX_SINGLE_STRING_CHARS * 4))
        if end < 0:
            end = min(len(data), str_start + MAX_SINGLE_STRING_CHARS * 4)
        text = data[str_start:end].decode("utf-8", errors="replace")[:MAX_SINGLE_STRING_CHARS]
        decoded_bytes += max(1, len(text))
        if len(text) < MIN_STRING_LEN or _is_jvm_descriptor(text):
            continue
        out.append(text)
    return out, truncated


def _decode_res_string_pool(data: bytes, offset: int) -> tuple[list[str], int, bool]:
    """Decode one Android `RES_STRING_POOL_TYPE` chunk starting at `offset`."""
    if offset + _RES_STRING_POOL_HDR_BYTES > len(data):
        return [], offset, False
    chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
    if (
        chunk_type != _RES_STRING_POOL_TYPE
        or header_size < _RES_STRING_POOL_HDR_BYTES
        or chunk_size < header_size
        or offset + chunk_size > len(data)
    ):
        return [], offset, False
    string_count, _, flags, strings_start, _ = struct.unpack_from("<5I", data, offset + 8)
    truncated = string_count > _MAX_STRING_POOL_STRINGS
    count = min(string_count, _MAX_STRING_POOL_STRINGS)
    offsets_pos = offset + header_size
    if offsets_pos + count * 4 > offset + chunk_size:
        return [], offset + chunk_size, truncated
    str_base = offset + strings_start
    if str_base > offset + chunk_size:
        return [], offset + chunk_size, truncated
    is_utf8 = bool(flags & _RES_STRING_POOL_UTF8_FLAG)
    chunk_end = offset + chunk_size
    raw_offsets = struct.unpack_from(f"<{count}I", data, offsets_pos)

    strings: list[str] = []
    decoded_bytes = 0
    for rel in raw_offsets:
        if decoded_bytes >= MAX_DECODED_POOL_BYTES:
            truncated = True
            break
        pos = str_base + rel
        if pos >= chunk_end:
            strings.append("")
            decoded_bytes += 1
            continue
        if is_utf8:
            # Two length fields: UTF-16 char length, then UTF-8 byte length.
            _, pos = _read_res_len8(data, pos, chunk_end)
            byte_len, pos = _read_res_len8(data, pos, chunk_end)
            end = min(pos + min(byte_len, MAX_SINGLE_STRING_CHARS * 4), chunk_end)
            text = data[pos:end].decode("utf-8", errors="replace")[:MAX_SINGLE_STRING_CHARS]
        else:
            char_len, pos = _read_res_len16(data, pos, chunk_end)
            end = min(pos + min(char_len, MAX_SINGLE_STRING_CHARS) * 2, chunk_end)
            text = data[pos:end].decode("utf-16-le", errors="replace")[:MAX_SINGLE_STRING_CHARS]
        strings.append(text)
        decoded_bytes += max(1, len(text))
    return strings, chunk_end, truncated


def _read_res_len8(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos >= end:
        return 0, end
    first = data[pos]
    pos += 1
    if first & 0x80:
        if pos >= end:
            return 0, end
        second = data[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _read_res_len16(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos + 2 > end:
        return 0, end
    (first,) = struct.unpack_from("<H", data, pos)
    pos += 2
    if first & 0x8000:
        if pos + 2 > end:
            return 0, end
        (second,) = struct.unpack_from("<H", data, pos)
        pos += 2
        return ((first & 0x7FFF) << 16) | second, pos
    return first, pos


def _strings_xml_lines(data: bytes) -> tuple[list[str], bool]:
    if len(data) >= _RES_CHUNK_HDR_BYTES and struct.unpack_from("<HH", data, 0) == (
        _RES_XML_TYPE,
        _RES_CHUNK_HDR_BYTES,
    ):
        pool_strings, _, truncated = _decode_res_string_pool(data, _RES_CHUNK_HDR_BYTES)
        return [s for s in pool_strings if len(s) >= MIN_STRING_LEN], truncated
    lowered = data[:8192].lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        return [], False
    text = data.decode("utf-8", errors="replace")
    try:
        root = ET.fromstring(text)  # noqa: S314 (DOCTYPE/ENTITY rejected above)
    except (ET.ParseError, ExpatError):
        return [
            line.strip() for line in text.splitlines() if len(line.strip()) >= MIN_STRING_LEN
        ], False
    lines: list[str] = []
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag == "string":
            name = elem.attrib.get("name", "").strip()
            val = "".join(elem.itertext()).strip()
            if val:
                lines.append(f'{name} = "{val}"' if name else val)
        elif tag in {"string-array", "array"}:
            name = elem.attrib.get("name", "").strip()
            for child in elem:
                val = "".join(child.itertext()).strip()
                if val:
                    lines.append(f'{name} = "{val}"' if name else val)
    return lines, False


def _arsc_lines(data: bytes) -> tuple[list[str], bool]:
    if len(data) < _RES_TABLE_HDR_BYTES:
        return [], False
    chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, 0)
    if (
        chunk_type != _RES_TABLE_TYPE
        or header_size < _RES_TABLE_HDR_BYTES
        or chunk_size > len(data)
    ):
        return [], False
    pos = header_size
    global_strings: list[str] = []
    used_indices: set[int] = set()
    lines: list[str] = []
    truncated = False

    while pos + _RES_CHUNK_HDR_BYTES <= chunk_size:
        sub_type, sub_hdr, sub_size = struct.unpack_from("<HHI", data, pos)
        if sub_size < _RES_CHUNK_HDR_BYTES or pos + sub_size > chunk_size:
            break
        if sub_type == _RES_STRING_POOL_TYPE and not global_strings:
            global_strings, _, pool_truncated = _decode_res_string_pool(data, pos)
            truncated = truncated or pool_truncated
        elif sub_type == _RES_TABLE_PACKAGE_TYPE and sub_hdr >= _RES_PKG_MIN_HDR_BYTES:
            pkg_lines, pkg_truncated = _walk_arsc_package(
                data[pos : pos + sub_size], sub_hdr, global_strings, used_indices
            )
            lines.extend(pkg_lines)
            truncated = truncated or pkg_truncated
        pos += sub_size

    for idx, text in enumerate(global_strings):
        if idx not in used_indices and len(text) >= MIN_STRING_LEN:
            lines.append(text)
    return lines, truncated


def _walk_arsc_package(
    pkg_data: bytes,
    pkg_hdr: int,
    global_strings: list[str],
    used_indices: set[int],
) -> tuple[list[str], bool]:
    if len(pkg_data) < _RES_PKG_MIN_HDR_BYTES:
        return [], False
    key_strings_off = struct.unpack_from("<I", pkg_data, 276)[0]
    key_strings: list[str] = []
    truncated = False
    if key_strings_off and key_strings_off < len(pkg_data):
        key_strings, _, truncated = _decode_res_string_pool(pkg_data, key_strings_off)

    lines: list[str] = []
    pos = pkg_hdr
    while pos + _RES_CHUNK_HDR_BYTES <= len(pkg_data) and len(lines) < _MAX_ARSC_ENTRIES:
        sub_type, sub_hdr, sub_size = struct.unpack_from("<HHI", pkg_data, pos)
        if sub_size < _RES_CHUNK_HDR_BYTES or pos + sub_size > len(pkg_data):
            break
        if (
            sub_type == _RES_TABLE_TYPE_TYPE
            and sub_hdr >= _RES_TYPE_MIN_HDR_BYTES
            and pos + _RES_TYPE_MIN_HDR_BYTES <= len(pkg_data)
        ):
            _collect_arsc_type_entries(
                pkg_data[pos : pos + sub_size],
                sub_hdr,
                global_strings=global_strings,
                key_strings=key_strings,
                used_indices=used_indices,
                lines=lines,
            )
        pos += sub_size
    return lines, truncated


def _collect_arsc_type_entries(
    type_data: bytes,
    sub_hdr: int,
    *,
    global_strings: list[str],
    key_strings: list[str],
    used_indices: set[int],
    lines: list[str],
) -> None:
    entry_count, entries_start = struct.unpack_from("<II", type_data, 12)
    offsets_pos = sub_hdr
    count = min(entry_count, _MAX_ARSC_ENTRIES)
    if offsets_pos + count * 4 > len(type_data) or entries_start > len(type_data):
        return
    offsets = struct.unpack_from(f"<{count}I", type_data, offsets_pos)
    for rel in offsets:
        if rel == _RES_NO_ENTRY:
            continue
        entry_pos = entries_start + rel
        if entry_pos + _RES_ENTRY_MIN_BYTES > len(type_data):
            continue
        _, flags, key_idx = struct.unpack_from("<HHI", type_data, entry_pos)
        if flags & 0x0001:
            continue
        _, _, data_type, val_idx = struct.unpack_from("<HBBI", type_data, entry_pos + 8)
        if data_type == _RES_VALUE_TYPE_STRING and 0 <= val_idx < len(global_strings):
            val = global_strings[val_idx]
            if val:
                used_indices.add(val_idx)
                key = key_strings[key_idx] if 0 <= key_idx < len(key_strings) else ""
                lines.append(f'{key} = "{val}"' if key else val)


def _flatten_structured(value: Any, *, prefix: str = "") -> list[str]:
    lines: list[str] = []
    nodes = 0
    stack: list[tuple[Any, str, int]] = [(value, prefix, 0)]
    while stack:
        current, key, depth = stack.pop()
        if depth > MAX_STRUCT_DEPTH:
            continue
        nodes += 1
        if nodes > MAX_STRUCT_NODES:
            break
        if isinstance(current, dict):
            items = list(current.items())
            for k, v in reversed(items):
                stack.append((v, str(k), depth + 1))
        elif isinstance(current, (list, tuple)):
            for item in reversed(current):
                stack.append((item, key, depth + 1))
        elif isinstance(current, str):
            text = current.strip()
            if len(text) >= MIN_STRING_LEN or (key and text):
                lines.append(f'{key} = "{text}"' if key else text)
    return lines


def _write_apk_entries(
    zf: zipfile.ZipFile,
    infos: list[zipfile.ZipInfo],
    writer: _OutputWriter,
    *,
    remaining_read: int,
    max_entry_bytes: int,
    parser: Callable[[bytes], tuple[list[str], bool]],
    in_config: bool,
) -> int:
    for info in infos:
        if remaining_read <= 0 or writer.remaining_total_bytes == 0:
            writer.truncated = True
            break
        data = _read_zip_entry(zf, info, max_bytes=max_entry_bytes, remaining_total=remaining_read)
        if data is None:
            writer.truncated = True
            continue
        remaining_read -= len(data)
        lines, entry_truncated = parser(data)
        if entry_truncated:
            writer.truncated = True
        writer.write_lines(_clean_label(info.filename), "utf-8", lines, in_config=in_config)
    return remaining_read


def _extract_apk_strings(source: BinaryIO, writer: _OutputWriter) -> None:
    try:
        with zipfile.ZipFile(source, "r") as zf:
            infos = zf.infolist()
            dex_infos = sorted(
                (info for info in infos if _DEX_FILE_RE.fullmatch(info.filename)),
                key=lambda info: info.filename,
            )
            xml_infos = sorted(
                (info for info in infos if _VALUES_XML_RE.fullmatch(info.filename)),
                key=lambda info: info.filename,
            )
            arsc_infos = [info for info in infos if info.filename == "resources.arsc"]

            if len(xml_infos) > MAX_BUNDLE_FILES:
                writer.truncated = True
            remaining_read = _write_apk_entries(
                zf,
                xml_infos[:MAX_BUNDLE_FILES],
                writer,
                remaining_read=MAX_TOTAL_READ_BYTES,
                max_entry_bytes=MAX_CONFIG_ENTRY_BYTES,
                parser=_strings_xml_lines,
                in_config=True,
            )
            remaining_read = _write_apk_entries(
                zf,
                arsc_infos,
                writer,
                remaining_read=remaining_read,
                max_entry_bytes=MAX_ZIP_ENTRY_BYTES,
                parser=_arsc_lines,
                in_config=True,
            )
            if len(dex_infos) > MAX_DEX_FILES:
                writer.truncated = True
            _write_apk_entries(
                zf,
                dex_infos[:MAX_DEX_FILES],
                writer,
                remaining_read=remaining_read,
                max_entry_bytes=MAX_ZIP_ENTRY_BYTES,
                parser=_dex_strings,
                in_config=False,
            )
    except zipfile.BadZipFile as exc:
        raise BinaryStringRejected("corrupt_binary") from exc


def _plist_lines(data: bytes) -> list[str]:
    # Apple XML plists carry `<!DOCTYPE plist ...>`; forbid only entity declarations.
    if not data.startswith(b"bplist00") and b"<!entity" in data[:8192].lower():
        return []
    try:
        loaded = plistlib.loads(data)
    except (
        plistlib.InvalidFileException,
        ExpatError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ):
        return []
    return _flatten_structured(loaded)


def _json_lines(data: bytes) -> list[str]:
    if b"\x00" in data:
        return []
    text = data.decode("utf-8", errors="replace")
    try:
        loaded = json.loads(text)
    except (ValueError, RecursionError):
        return [line.strip() for line in text.splitlines() if len(line.strip()) >= MIN_STRING_LEN]
    return _flatten_structured(loaded)


def _extract_ipa_strings(source: BinaryIO, writer: _OutputWriter) -> None:
    try:
        with zipfile.ZipFile(source, "r") as zf:
            bundle_infos = sorted(
                (info for info in zf.infolist() if _IPA_BUNDLE_FILE_RE.fullmatch(info.filename)),
                key=lambda info: info.filename,
            )
            if len(bundle_infos) > MAX_BUNDLE_FILES:
                writer.truncated = True
            remaining_read = MAX_TOTAL_READ_BYTES
            for info in bundle_infos[:MAX_BUNDLE_FILES]:
                if remaining_read <= 0 or writer.remaining_total_bytes == 0:
                    writer.truncated = True
                    break
                data = _read_zip_entry(
                    zf, info, max_bytes=MAX_CONFIG_ENTRY_BYTES, remaining_total=remaining_read
                )
                if data is None:
                    writer.truncated = True
                    continue
                remaining_read -= len(data)
                lower = info.filename.lower()
                lines = _plist_lines(data) if lower.endswith(".plist") else _json_lines(data)
                writer.write_lines(_clean_label(info.filename), "utf-8", lines, in_config=True)
    except zipfile.BadZipFile as exc:
        raise BinaryStringRejected("corrupt_binary") from exc


def extract_binary_strings(path: Path, dest_dir: Path) -> ExtractionResult:
    """Detect binary format and extract bounded strings into `dest_dir`."""
    try:
        facts = detect_binary(path)
    except BinaryRejected as rejected:
        reason = _DETECT_REASON_MAP.get(rejected.reason, "unsupported_format")
        raise BinaryStringRejected(reason) from rejected

    fmt = str(facts["format"])
    with open(path, "rb", opener=_open_no_follow) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        if info.st_size > MAX_INPUT_BYTES:
            raise BinaryStringRejected("input_too_large")

        writer = _OutputWriter(dest_dir)
        if fmt in {"elf", "pe", "macho", "macho_fat"}:
            _extract_native_strings(source, info.st_size, fmt, writer)
        elif fmt == "apk":
            _extract_apk_strings(source, writer)
        elif fmt == "ipa":
            _extract_ipa_strings(source, writer)
        else:
            raise BinaryStringRejected("unsupported_format")

    return ExtractionResult(
        format=fmt,
        sources=tuple(writer.sources),
        total_bytes=writer.total_bytes,
        truncated=writer.truncated,
    )
