"""Unit tests for stdlib-only binary string extraction (`sandbox_tools/binary_strings.py`, #103)."""

import json
import plistlib
import struct
import zipfile
from pathlib import Path

import pytest

from attacksurf.sandbox_tools import binary_strings
from attacksurf.sandbox_tools.binary_strings import BinaryStringRejected, extract_binary_strings


def _build_elf64(sections: list[tuple[str, int, bytes]], *, endian: str = "<") -> bytes:
    """Build a minimal valid ELF64 binary with the given `(name, sh_type, data)` sections."""
    shstrtab = bytearray(b"\x00")
    name_offsets: list[int] = [0]
    for name, _, _ in sections:
        name_offsets.append(len(shstrtab))
        shstrtab.extend(name.encode("ascii") + b"\x00")
    shstr_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    ehdr_size = 64
    body = bytearray(ehdr_size)
    section_entries: list[tuple[int, int, int, int]] = [(0, 0, 0, 0)]

    for idx, (_, sh_type, data) in enumerate(sections):
        off = len(body)
        body.extend(data)
        section_entries.append((name_offsets[idx + 1], sh_type, off, len(data)))

    shstr_off = len(body)
    body.extend(shstrtab)
    section_entries.append((shstr_name_off, 3, shstr_off, len(shstrtab)))

    e_shoff = len(body)
    shdr_struct = struct.Struct(endian + "IIQQQQIIQQ")
    for s_name, s_type, s_off, s_size in section_entries:
        body.extend(shdr_struct.pack(s_name, s_type, 0, 0, s_off, s_size, 0, 0, 1, 0))

    ident = b"\x7fELF" + bytes([2, 1 if endian == "<" else 2, 1]) + bytes(9)
    struct.pack_into(
        endian + "16sHHIQQQIHHHHHH",
        body,
        0,
        ident,
        2,
        0x3E,
        1,
        0,
        0,
        e_shoff,
        0,
        ehdr_size,
        0,
        0,
        shdr_struct.size,
        len(section_entries),
        len(section_entries) - 1,
    )
    return bytes(body)


def _build_pe64(sections: list[tuple[str, bytes]]) -> bytes:
    """Build a minimal valid PE32+ executable with the given `(name, data)` sections."""
    lfanew = 0x80
    opt_size = 0xF0
    sec_off = lfanew + 24 + opt_size
    raw_start = sec_off + len(sections) * 40
    buf = bytearray(raw_start)
    buf[0:2] = b"MZ"
    struct.pack_into("<L", buf, 60, lfanew)
    struct.pack_into(
        "<4sHHIIIHH",
        buf,
        lfanew,
        b"PE\x00\x00",
        0x8664,
        len(sections),
        0,
        0,
        0,
        opt_size,
        0x22,
    )
    struct.pack_into("<H", buf, lfanew + 24, 0x20B)

    for idx, (name, data) in enumerate(sections):
        ptr = len(buf)
        buf.extend(data)
        raw_name = name.encode("ascii")[:8].ljust(8, b"\x00")
        struct.pack_into(
            "<8s6I2HI",
            buf,
            sec_off + idx * 40,
            raw_name,
            len(data),
            0x1000 * (idx + 1),
            len(data),
            ptr,
            0,
            0,
            0,
            0,
            0x40000040,
        )
    return bytes(buf)


def _build_macho64(sections: list[tuple[str, str, bytes]]) -> bytes:
    """Build a minimal 64-bit Mach-O binary with `(segname, sectname, data)` sections."""
    hdr_size = 32
    seg_size = 72
    sect_size = 80
    cmd_size = seg_size + len(sections) * sect_size
    data_start = hdr_size + cmd_size
    buf = bytearray(data_start)
    struct.pack_into("<8I", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, cmd_size, 0, 0)
    struct.pack_into(
        "<2I16s4Q4I",
        buf,
        hdr_size,
        0x19,
        cmd_size,
        b"__TEXT",
        0,
        0x1000,
        0,
        0,
        0,
        0,
        len(sections),
        0,
    )

    for idx, (seg, sect, data) in enumerate(sections):
        off = len(buf)
        buf.extend(data)
        struct.pack_into(
            "<16s16s2Q8I",
            buf,
            hdr_size + seg_size + idx * sect_size,
            sect.encode("ascii")[:16],
            seg.encode("ascii")[:16],
            0x1000 + off,
            len(data),
            off,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )
    return bytes(buf)


def _build_fat_macho(slices: list[bytes]) -> bytes:
    header_size = 8 + len(slices) * 20
    buf = bytearray(header_size)
    struct.pack_into(">2L", buf, 0, 0xCAFEBABE, len(slices))
    for idx, sl in enumerate(slices):
        off = len(buf)
        buf.extend(sl)
        struct.pack_into(">5L", buf, 8 + idx * 20, 0x0100000C, 0, off, len(sl), 14)
    return bytes(buf)


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _build_dex(strings: list[str]) -> bytes:
    """Build a minimal DEX file with `strings` in `string_ids`."""
    header_size = 112
    str_ids_off = header_size
    data_off = str_ids_off + len(strings) * 4
    buf = bytearray(data_off)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<2I", buf, 56, len(strings), str_ids_off)
    for idx, item in enumerate(strings):
        encoded = item.encode("utf-8")
        struct.pack_into("<I", buf, str_ids_off + idx * 4, len(buf))
        buf.extend(_encode_uleb128(len(item)))
        buf.extend(encoded + b"\x00")
    struct.pack_into("<I", buf, 32, len(buf))
    return bytes(buf)


def _build_string_pool(strings: list[str], *, utf8: bool = True) -> bytes:
    """Build an Android `RES_STRING_POOL_TYPE` chunk."""
    header_size = 28
    offsets_size = len(strings) * 4
    strings_start = header_size + offsets_size
    pool = bytearray()
    offsets: list[int] = []
    for text in strings:
        offsets.append(len(pool))
        if utf8:
            raw = text.encode("utf-8")
            pool.append(min(len(text), 0x7F))
            pool.append(min(len(raw), 0x7F))
            pool.extend(raw + b"\x00")
        else:
            raw = text.encode("utf-16-le")
            pool.extend(struct.pack("<H", len(text)))
            pool.extend(raw + b"\x00\x00")
    while len(pool) % 4:
        pool.append(0)
    chunk_size = strings_start + len(pool)
    flags = (1 << 8) if utf8 else 0
    header = struct.pack(
        "<HHI5I", 0x0001, header_size, chunk_size, len(strings), 0, flags, strings_start, 0
    )
    offset_bytes = struct.pack(f"<{len(offsets)}I", *offsets) if offsets else b""
    return header + offset_bytes + bytes(pool)


def _build_arsc(entries: list[tuple[str, str]], *, extra_global: tuple[str, ...] = ()) -> bytes:
    """Build a minimal Android `resources.arsc` (`RES_TABLE_TYPE`) with string entries."""
    global_strings = [val for _, val in entries] + list(extra_global)
    global_pool = _build_string_pool(global_strings, utf8=True)
    key_pool = _build_string_pool([key for key, _ in entries], utf8=False)

    type_hdr_size = 20
    entry_offsets = [i * 16 for i in range(len(entries))]
    entries_start = type_hdr_size + len(entry_offsets) * 4
    entries_blob = bytearray()
    for idx in range(len(entries)):
        entries_blob.extend(struct.pack("<HHI", 8, 0, idx))
        entries_blob.extend(struct.pack("<HBBI", 8, 0, 0x03, idx))
    type_size = entries_start + len(entries_blob)
    type_chunk = (
        struct.pack(
            "<HHIBBHII", 0x0201, type_hdr_size, type_size, 1, 0, 0, len(entries), entries_start
        )
        + (struct.pack(f"<{len(entry_offsets)}I", *entry_offsets) if entry_offsets else b"")
        + bytes(entries_blob)
    )

    pkg_hdr_size = 288
    key_strings_off = pkg_hdr_size
    pkg_size = pkg_hdr_size + len(key_pool) + len(type_chunk)
    pkg_hdr = bytearray(pkg_hdr_size)
    struct.pack_into("<HHI", pkg_hdr, 0, 0x0200, pkg_hdr_size, pkg_size)
    struct.pack_into("<I", pkg_hdr, 8, 0x7F)
    struct.pack_into("<I", pkg_hdr, 276, key_strings_off)
    pkg_chunk = bytes(pkg_hdr) + key_pool + type_chunk

    table_hdr_size = 12
    total_size = table_hdr_size + len(global_pool) + len(pkg_chunk)
    table_hdr = struct.pack("<HHII", 0x0002, table_hdr_size, total_size, 1)
    return table_hdr + global_pool + pkg_chunk


def _make_zip(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def test_extract_elf_ascii_and_utf16le_per_section(tmp_path: Path) -> None:
    token = "ghp_" + "A" * 36
    rodata = (
        token.encode("ascii")
        + b"\x00"
        + "https://api.acme.com/v1".encode("utf-16-le")
        + b"\x00\x00"
    )
    elf = _build_elf64(
        [
            (".text", 1, b"\x90\x90https://code.example.invalid\x00"),
            (".symtab", 2, b"ignored_symbol_table_entry\x00"),
            (".rodata", 1, rodata),
        ]
    )
    binary = tmp_path / "sample.elf"
    binary.write_bytes(elf)

    result = extract_binary_strings(binary, tmp_path / "out")

    assert result.format == "elf"
    by_source = {
        (s.source, s.encoding): (tmp_path / "out" / s.file_name).read_text() for s in result.sources
    }
    assert token in by_source[(".rodata", "ascii")]
    assert "https://api.acme.com/v1" in by_source[(".rodata", "utf-16le")]
    assert all(src != ".symtab" for src, _ in by_source)


def test_extract_elf_big_endian_and_stripped_raw_fallback(tmp_path: Path) -> None:
    elf_be = _build_elf64([(".rodata", 1, b"http://be.internal:8080\x00")], endian=">")
    be_path = tmp_path / "be.elf"
    be_path.write_bytes(elf_be)
    be_res = extract_binary_strings(be_path, tmp_path / "out_be")
    assert any(s.source == ".rodata" for s in be_res.sources)

    stripped = bytearray(64)
    stripped[0:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", stripped, 16, 2, 0x3E, 1, 0, 0, 0, 0, 64, 0, 0, 64, 0, 0)
    stripped.extend(b"\x00https://stripped.acme.com\x00")
    stripped_path = tmp_path / "stripped.elf"
    stripped_path.write_bytes(bytes(stripped))
    raw_res = extract_binary_strings(stripped_path, tmp_path / "out_raw")
    assert [s.source for s in raw_res.sources] == ["raw"]
    raw_text = (tmp_path / "out_raw" / raw_res.sources[0].file_name).read_text()
    assert "https://stripped.acme.com" in raw_text


def test_extract_pe_utf16le_and_macho_fat_slices(tmp_path: Path) -> None:
    rdata = "http://win.acme.com/api".encode("utf-16-le") + b"\x00\x00"
    pe_bytes = _build_pe64([(".rdata", rdata)])
    pe_path = tmp_path / "app.exe"
    pe_path.write_bytes(pe_bytes)
    pe_res = extract_binary_strings(pe_path, tmp_path / "out_pe")
    assert pe_res.format == "pe"
    assert any(s.source == ".rdata" and s.encoding == "utf-16le" for s in pe_res.sources)

    slice0 = _build_macho64([("__TEXT", "__cstring", b"https://s0.acme.com\x00")])
    slice1 = _build_macho64([("__TEXT", "__cstring", b"https://s1.acme.com\x00")])
    fat_path = tmp_path / "app.fat"
    fat_path.write_bytes(_build_fat_macho([slice0, slice1]))
    fat_res = extract_binary_strings(fat_path, tmp_path / "out_fat")
    assert fat_res.format == "macho_fat"
    sources = {s.source for s in fat_res.sources}
    assert {"slice:0/__TEXT,__cstring", "slice:1/__TEXT,__cstring"} <= sources


def test_chunk_boundary_carry_preserves_split_strings_without_duplication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(binary_strings, "CHUNK_BYTES", 16)
    secret = "AKIA" + "B" * 16
    utf16_url = "https://boundary.acme.com"
    payload = (
        b"\x00" * 14
        + secret.encode("ascii")
        + b"\x00\x00"
        + utf16_url.encode("utf-16-le")
        + b"\x00\x00"
    )
    elf_path = tmp_path / "chunk.elf"
    elf_path.write_bytes(_build_elf64([(".rodata", 1, payload)]))

    res = extract_binary_strings(elf_path, tmp_path / "out")
    by_enc = {
        s.encoding: (tmp_path / "out" / s.file_name).read_text().splitlines() for s in res.sources
    }
    assert by_enc["ascii"].count(secret) == 1
    assert by_enc["utf-16le"].count(utf16_url) == 1


def test_section_and_total_caps_set_truncated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(binary_strings, "MAX_SECTION_OUTPUT_BYTES", 32)
    monkeypatch.setattr(binary_strings, "MAX_SECTIONS", 1)
    ro_data = b"AAAA_111111111111111\x00BBBB_222222222222222\x00CCCC_333333333333333\x00"
    elf = _build_elf64(
        [
            (".rodata", 1, ro_data),
            (".data", 1, b"https://dropped-section.acme.com\x00"),
        ]
    )
    elf_path = tmp_path / "capped.elf"
    elf_path.write_bytes(elf)

    res = extract_binary_strings(elf_path, tmp_path / "out")
    assert res.truncated is True
    assert len(res.sources) == 1
    assert res.sources[0].bytes_written <= 32


def test_extract_apk_dex_strings_xml_axml_and_arsc(tmp_path: Path) -> None:
    dex = _build_dex(
        [
            "Ljava/lang/String;",
            "(Ljava/lang/String;)V",
            "https://dex.acme.com/api",
            "x",
        ]
    )
    xml_plain = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<resources><string name="api_host">api.acme.com</string>'
        b'<string-array name="urls"><item>http://legacy.acme.com</item></string-array></resources>'
    )
    axml_pool = _build_string_pool(["https://axml.acme.com", "ok"], utf8=False)
    axml_bytes = struct.pack("<HHI", 0x0003, 0x0008, 8 + len(axml_pool)) + axml_pool
    arsc = _build_arsc(
        [("backend_url", "https://arsc.acme.com")], extra_global=("http://extra.acme.com",)
    )

    apk_path = _make_zip(
        tmp_path / "app.apk",
        {
            "AndroidManifest.xml": b"manifest",
            "classes.dex": dex,
            "res/values/strings.xml": xml_plain,
            "res/values-es/strings.xml": axml_bytes,
            "resources.arsc": arsc,
        },
    )

    res = extract_binary_strings(apk_path, tmp_path / "out")
    assert res.format == "apk"
    by_source = {
        s.source: (s.in_config, (tmp_path / "out" / s.file_name).read_text()) for s in res.sources
    }

    assert by_source["classes.dex"][0] is False
    assert "https://dex.acme.com/api" in by_source["classes.dex"][1]
    assert "Ljava/lang/String;" not in by_source["classes.dex"][1]

    assert by_source["res/values/strings.xml"][0] is True
    assert 'api_host = "api.acme.com"' in by_source["res/values/strings.xml"][1]
    assert 'urls = "http://legacy.acme.com"' in by_source["res/values/strings.xml"][1]

    assert by_source["res/values-es/strings.xml"][0] is True
    assert "https://axml.acme.com" in by_source["res/values-es/strings.xml"][1]

    assert by_source["resources.arsc"][0] is True
    assert 'backend_url = "https://arsc.acme.com"' in by_source["resources.arsc"][1]
    assert "http://extra.acme.com" in by_source["resources.arsc"][1]


def test_extract_ipa_xml_binary_plist_and_json_and_blocks_entities(tmp_path: Path) -> None:
    xml_plist = plistlib.dumps(
        {"APIHost": "api.acme.com", "Fallback": "http://cdn.acme.com/v1"}, fmt=plistlib.FMT_XML
    )
    assert b"<!DOCTYPE plist" in xml_plist
    bin_plist = plistlib.dumps({"Token": "stripe_key_placeholder"}, fmt=plistlib.FMT_BINARY)
    entity_plist = (
        b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY xxe "bad">]>'
        b"<plist><string>&xxe;</string></plist>"
    )
    cfg_json = json.dumps({"endpoint": "https://json.acme.com"}).encode("utf-8")

    ipa_path = _make_zip(
        tmp_path / "app.ipa",
        {
            "Payload/App.app/Info.plist": xml_plist,
            "Payload/App.app/Settings.plist": bin_plist,
            "Payload/App.app/Evil.plist": entity_plist,
            "Payload/App.app/Broken.plist": b"<plist><dict>",
            "Payload/App.app/config.json": cfg_json,
        },
    )

    res = extract_binary_strings(ipa_path, tmp_path / "out")
    assert res.format == "ipa"
    by_source = {
        s.source: (s.in_config, (tmp_path / "out" / s.file_name).read_text()) for s in res.sources
    }
    assert 'APIHost = "api.acme.com"' in by_source["Payload/App.app/Info.plist"][1]
    assert 'Token = "stripe_key_placeholder"' in by_source["Payload/App.app/Settings.plist"][1]
    assert 'endpoint = "https://json.acme.com"' in by_source["Payload/App.app/config.json"][1]
    assert "Payload/App.app/Evil.plist" not in by_source
    assert "Payload/App.app/Broken.plist" not in by_source


def test_rejects_zip_bomb_symlink_unsafe_path_and_non_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bomb = _make_zip(
        tmp_path / "bomb.apk",
        {"AndroidManifest.xml": b"m", "classes.dex": b"A" * 4096},
    )
    monkeypatch.setattr(binary_strings, "_RATIO_CHECK_MIN_BYTES", 100)
    monkeypatch.setattr(binary_strings, "MAX_COMPRESSION_RATIO", 2)
    with pytest.raises(BinaryStringRejected) as exc:
        extract_binary_strings(bomb, tmp_path / "out_bomb")
    assert exc.value.reason == "ratio_cap"

    sym = tmp_path / "sym.apk"
    with zipfile.ZipFile(sym, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"m")
        info = zipfile.ZipInfo("classes.dex")
        info.external_attr = 0o120777 << 16
        zf.writestr(info, b"/etc/passwd")
    with pytest.raises(BinaryStringRejected) as exc2:
        extract_binary_strings(sym, tmp_path / "out_sym")
    assert exc2.value.reason == "corrupt_binary"

    text = tmp_path / "plain.txt"
    text.write_text("hello world\n", encoding="utf-8")
    with pytest.raises(BinaryStringRejected) as exc3:
        extract_binary_strings(text, tmp_path / "out_txt")
    assert exc3.value.reason == "unsupported_format"


def test_bounds_repeated_offset_arsc_and_dex_string_pools(tmp_path: Path) -> None:
    repeated_val = "A" * 4096
    raw_val = repeated_val.encode("utf-8")
    repeat_count = 1500

    # 1. Repeated-offset ARSC string pool: 1,500 offsets pointing to one 4 KiB string (~6 MiB).
    pool_entry = (
        bytes([0x80 | (4096 >> 8), 4096 & 0xFF, 0x80 | (len(raw_val) >> 8), len(raw_val) & 0xFF])
        + raw_val
        + b"\x00"
    )
    pool_hdr_size = 28
    strings_start = pool_hdr_size + repeat_count * 4
    pool_size = strings_start + len(pool_entry)
    pool = (
        struct.pack(
            "<HHI5I", 0x0001, pool_hdr_size, pool_size, repeat_count, 0, 1 << 8, strings_start, 0
        )
        + struct.pack(f"<{repeat_count}I", *([0] * repeat_count))
        + pool_entry
    )
    arsc = struct.pack("<HHII", 0x0002, 12, 12 + len(pool), 1) + pool

    # 2. Repeated-offset DEX string table: 1,500 offsets pointing to one 4 KiB string.
    dex_hdr_size = 112
    str_off = dex_hdr_size + repeat_count * 4
    dex_buf = bytearray(str_off)
    dex_buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", dex_buf, 40, 0x12345678)
    struct.pack_into("<2I", dex_buf, 56, repeat_count, dex_hdr_size)
    for idx in range(repeat_count):
        struct.pack_into("<I", dex_buf, dex_hdr_size + idx * 4, str_off)
    dex_buf.extend(_encode_uleb128(len(repeated_val)))
    dex_buf.extend(raw_val + b"\x00")
    struct.pack_into("<I", dex_buf, 32, len(dex_buf))

    apk_path = _make_zip(
        tmp_path / "repeated_pool.apk",
        {
            "AndroidManifest.xml": b"manifest",
            "resources.arsc": arsc,
            "classes.dex": bytes(dex_buf),
        },
    )
    res = extract_binary_strings(apk_path, tmp_path / "out_pool")
    assert res.format == "apk"
    assert res.truncated is True
    assert res.total_bytes <= binary_strings.MAX_TOTAL_OUTPUT_BYTES
