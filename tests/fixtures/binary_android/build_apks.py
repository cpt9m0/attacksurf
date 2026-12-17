"""Generate minimal deterministic fixture APKs for #105.

Run from the repository root:
    uv run python tests/fixtures/binary_android/build_apks.py

Private keys are generated ephemerally at build time and never saved or committed.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import io
import struct
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Sequence
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

OUT_DIR = Path(__file__).resolve().parent
ANDROID_URI = "http://schemas.android.com/apk/res/android"
ANDROID_PREFIX = f"{{{ANDROID_URI}}}"

# Standard AOSP attribute resource IDs from android.R.attr
_ATTR_RES_IDS: dict[str, int] = {
    "permission": 0x01010006,
    "readPermission": 0x01010007,
    "writePermission": 0x01010008,
    "name": 0x01010003,
    "enabled": 0x0101000E,
    "debuggable": 0x0101000F,
    "exported": 0x01010010,
    "scheme": 0x01010027,
    "host": 0x01010028,
    "port": 0x01010029,
    "minSdkVersion": 0x0101020C,
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270,
    "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC,
    "autoVerify": 0x010104EE,
    "networkSecurityConfig": 0x01010527,
}

_INT_ATTRS = frozenset({"minSdkVersion", "targetSdkVersion", "versionCode", "port"})
_BOOL_ATTRS = frozenset(
    {"debuggable", "allowBackup", "usesCleartextTraffic", "exported", "enabled", "autoVerify"}
)


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + b"\x00" * (4 - rem)


def _encode_string_pool(strings: list[str], *, utf8: bool = False) -> bytes:
    offsets: list[int] = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        if utf8:
            raw = s.encode("utf-8")
            u16_len = len(s.encode("utf-16-le")) // 2
            for val in (u16_len, len(raw)):
                if val < 0x80:
                    blob.append(val)
                else:
                    blob.append(0x80 | (val >> 8))
                    blob.append(val & 0xFF)
            blob.extend(raw)
            blob.append(0)
        else:
            raw = s.encode("utf-16-le")
            u16_len = len(raw) // 2
            if u16_len < 0x8000:
                blob.extend(struct.pack("<H", u16_len))
            else:
                blob.extend(struct.pack("<HH", 0x8000 | (u16_len >> 16), u16_len & 0xFFFF))
            blob.extend(raw)
            blob.extend(b"\x00\x00")

    padded_blob = _pad4(bytes(blob))
    header_size = 28
    offsets_bytes = struct.pack(f"<{len(offsets)}I", *offsets) if offsets else b""
    strings_start = header_size + len(offsets_bytes)
    flags = 0x00000100 if utf8 else 0
    total_size = strings_start + len(padded_blob)
    header = struct.pack(
        "<HHIIIIII",
        0x0001,
        header_size,
        total_size,
        len(strings),
        0,
        flags,
        strings_start,
        0,
    )
    return header + offsets_bytes + padded_blob


def _collect_axml_strings(
    root: ET.Element,
) -> tuple[list[str], list[str], dict[str, int]]:
    res_attrs: list[str] = []
    res_attr_set: set[str] = set()
    other_strings: list[str] = ["android", ANDROID_URI]
    other_set: set[str] = {"android", ANDROID_URI}

    def collect(elem: ET.Element) -> None:
        tag = elem.tag.split("}", 1)[-1]
        if tag not in other_set:
            other_set.add(tag)
            other_strings.append(tag)
        for k, v in elem.attrib.items():
            if k.startswith(ANDROID_PREFIX):
                local = k[len(ANDROID_PREFIX) :]
                if local not in res_attr_set and local in _ATTR_RES_IDS:
                    res_attr_set.add(local)
                    res_attrs.append(local)
            elif k not in other_set:
                other_set.add(k)
                other_strings.append(k)
            if v not in other_set:
                other_set.add(v)
                other_strings.append(v)
        for child in elem:
            collect(child)

    collect(root)
    pool_strings = res_attrs + [s for s in other_strings if s not in res_attr_set]
    return res_attrs, pool_strings, {s: i for i, s in enumerate(pool_strings)}


def _encode_attr(
    raw_k: str,
    raw_v: str,
    idx: dict[str, int],
    ns_uri_idx: int,
) -> bytes:
    if raw_k.startswith(ANDROID_PREFIX):
        local = raw_k[len(ANDROID_PREFIX) :]
        ns_idx = ns_uri_idx
    else:
        local = raw_k
        ns_idx = 0xFFFFFFFF
    name_idx = idx[local]
    raw_val_idx = idx[raw_v]
    if local in _BOOL_ATTRS and raw_v.lower() in {"true", "false"}:
        val_type = 0x12
        val_data = 0xFFFFFFFF if raw_v.lower() == "true" else 0
        raw_val_idx = 0xFFFFFFFF
    elif local in _INT_ATTRS and raw_v.isdigit():
        val_type = 0x10
        val_data = int(raw_v)
        raw_val_idx = 0xFFFFFFFF
    elif raw_v.startswith("@0x"):
        val_type = 0x01
        val_data = int(raw_v[1:], 16)
        raw_val_idx = 0xFFFFFFFF
    else:
        val_type = 0x03
        val_data = idx[raw_v]
    return struct.pack("<IIIHBBI", ns_idx, name_idx, raw_val_idx, 8, 0, val_type, val_data)


def encode_axml(xml_text: str) -> bytes:
    """Encode a hardcoded XML document into Android binary AXML format."""
    ET.register_namespace("android", ANDROID_URI)
    root = ET.fromstring(xml_text)  # noqa: S314 (hardcoded trusted fixture XML)

    res_attrs, pool_strings, idx = _collect_axml_strings(root)
    pool_chunk = _encode_string_pool(pool_strings, utf8=False)
    res_ids = [_ATTR_RES_IDS[name] for name in res_attrs]
    res_map_size = 8 + 4 * len(res_ids)
    res_map_chunk = struct.pack("<HHI", 0x0180, 8, res_map_size) + (
        struct.pack(f"<{len(res_ids)}I", *res_ids) if res_ids else b""
    )

    chunks = bytearray()
    ns_prefix_idx = idx["android"]
    ns_uri_idx = idx[ANDROID_URI]
    chunks.extend(struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, ns_prefix_idx, ns_uri_idx))

    line_no = 2

    def emit_elem(elem: ET.Element) -> None:
        nonlocal line_no
        tag_idx = idx[elem.tag.split("}", 1)[-1]]
        attr_items = list(elem.attrib.items())
        attrs_blob = b"".join(_encode_attr(k, v, idx, ns_uri_idx) for k, v in attr_items)
        start_size = 36 + len(attrs_blob)
        chunks.extend(
            struct.pack(
                "<HHIIIIIHHHHHH",
                0x0102,
                16,
                start_size,
                line_no,
                0xFFFFFFFF,
                0xFFFFFFFF,
                tag_idx,
                0x0014,
                20,
                len(attr_items),
                0,
                0,
                0,
            )
        )
        chunks.extend(attrs_blob)
        line_no += 1
        for child in elem:
            emit_elem(child)
        chunks.extend(
            struct.pack("<HHIIIII", 0x0103, 16, 24, line_no, 0xFFFFFFFF, 0xFFFFFFFF, tag_idx)
        )
        line_no += 1

    emit_elem(root)
    chunks.extend(
        struct.pack("<HHIIIII", 0x0101, 16, 24, line_no, 0xFFFFFFFF, ns_prefix_idx, ns_uri_idx)
    )

    body = pool_chunk + res_map_chunk + bytes(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def build_arsc_xml_entry(package_name: str, xml_rel_path: str) -> bytes:
    """Build a minimal resources.arsc mapping @0x7f010000 -> `xml_rel_path`."""
    global_pool = _encode_string_pool([xml_rel_path], utf8=True)
    type_strings = _encode_string_pool(["xml"], utf8=True)
    key_strings = _encode_string_pool(["network_security_config"], utf8=True)

    # RES_TABLE_TYPE_SPEC_TYPE (0x0202)
    spec_chunk = (
        struct.pack("<HHI", 0x0202, 16, 20)
        + struct.pack("<BBHI", 1, 0, 0, 1)
        + struct.pack("<I", 0)
    )

    # RES_TABLE_TYPE_TYPE (0x0201) with 1 entry (0x7f010000 -> global string index 0)
    config_size = 48
    config_bytes = struct.pack("<I", config_size) + bytes(config_size - 4)
    entries_start = 20 + config_size + 4
    entry_bytes = struct.pack("<HHI", 8, 0, 0) + struct.pack("<HBBI", 8, 0, 0x03, 0)
    type_size = entries_start + len(entry_bytes)
    type_chunk = (
        struct.pack("<HHI", 0x0201, 20 + config_size, type_size)
        + struct.pack("<BBHI", 1, 0, 0, 1)
        + struct.pack("<I", entries_start)
        + config_bytes
        + struct.pack("<I", 0)
        + entry_bytes
    )

    pkg_header_size = 288
    pkg_name_u16 = package_name.encode("utf-16-le")[:256].ljust(256, b"\x00")
    type_strings_offset = pkg_header_size
    key_strings_offset = type_strings_offset + len(type_strings)
    pkg_body = type_strings + key_strings + spec_chunk + type_chunk
    # Exact 288-byte ResTable_package header: 8 + 4 + 256 + 20 = 288
    pkg_chunk = (
        struct.pack("<HHI", 0x0200, pkg_header_size, pkg_header_size + len(pkg_body))
        + struct.pack("<I", 0x7F)
        + pkg_name_u16
        + struct.pack("<IIIII", type_strings_offset, 1, key_strings_offset, 1, 0)
        + pkg_body
    )

    table_size = 12 + len(global_pool) + len(pkg_chunk)
    return (
        struct.pack("<HHI", 0x0002, 12, table_size) + struct.pack("<I", 1) + global_pool + pkg_chunk
    )


def build_elf64_so(*, machine: int, hardened: bool) -> bytes:
    """Build a minimal valid ELF64 ET_DYN shared library for LIEF testing."""
    # Offsets (4 KiB page aligned for RELRO):
    # 0x0000: Ehdr (64) + Phdrs (3 or 4 * 56)
    # 0x0200: .dynstr
    # 0x0300: .dynsym
    # 0x0400: .hash (needed by LIEF dynamic symbol parsing in some ELF layouts)
    # 0x1000: .dynamic + .got (RELRO page)
    # 0x2000: .shstrtab + Shdrs
    dynstr = bytearray(b"\x00")

    def add_str(s: str) -> int:
        off = len(dynstr)
        dynstr.extend(s.encode("ascii") + b"\x00")
        return off

    soname_off = add_str("libnative.so")
    libc_off = add_str("libc.so")
    rpath_off = add_str("/tmp/evil") if not hardened else 0  # noqa: S108
    chk_fail_off = add_str("__stack_chk_fail") if hardened else 0
    printf_chk_off = add_str("__printf_chk") if hardened else 0

    dynsym_entries = [b"\x00" * 24]
    if hardened:
        # STB_GLOBAL (1<<4) | STT_FUNC (2) = 0x12
        dynsym_entries.append(struct.pack("<IBBHQQ", chk_fail_off, 0x12, 0, 0, 0, 0))
        dynsym_entries.append(struct.pack("<IBBHQQ", printf_chk_off, 0x12, 0, 0, 0, 0))
    dynsym = b"".join(dynsym_entries)

    # Build simple SysV .hash (nbucket=1, nchain=len(dynsym_entries))
    nchain = len(dynsym_entries)
    hash_sec = (
        struct.pack("<II", 1, nchain)
        + struct.pack("<I", 1 if nchain > 1 else 0)
        + b"\x00" * (4 * nchain)
    )

    dyn_entries: list[tuple[int, int]] = [
        (1, libc_off),  # DT_NEEDED
        (14, soname_off),  # DT_SONAME
        (5, 0x0200),  # DT_STRTAB
        (6, 0x0300),  # DT_SYMTAB
        (4, 0x0400),  # DT_HASH
        (10, len(dynstr)),  # DT_STRSZ
        (11, 24),  # DT_SYMENT
    ]
    if hardened:
        dyn_entries.append((24, 0))  # DT_BIND_NOW
        dyn_entries.append((30, 0x8))  # DT_FLAGS (DF_BIND_NOW)
        dyn_entries.append((0x6FFFFFFB, 1))  # DT_FLAGS_1 (DF_1_NOW)
    else:
        dyn_entries.append((29, rpath_off))  # DT_RUNPATH
    dyn_entries.append((0, 0))  # DT_NULL
    dynamic_bytes = b"".join(struct.pack("<qQ", tag, val) for tag, val in dyn_entries)

    shstr = bytearray(b"\x00")

    def add_shstr(s: str) -> int:
        off = len(shstr)
        shstr.extend(s.encode("ascii") + b"\x00")
        return off

    sh_dynstr = add_shstr(".dynstr")
    sh_dynsym = add_shstr(".dynsym")
    sh_hash = add_shstr(".hash")
    sh_dynamic = add_shstr(".dynamic")
    sh_shstr = add_shstr(".shstrtab")

    # Program headers: PT_LOAD (RX), PT_LOAD (RW at 0x1000), PT_DYNAMIC, PT_GNU_STACK, [RELRO]
    phdrs: list[bytes] = [
        # PT_LOAD 1 (RX, 0x0000..0x0600)
        struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 0x0600, 0x0600, 0x1000),
        # PT_LOAD 2 (RW, 0x1000..0x1200)
        struct.pack("<IIQQQQQQ", 1, 6, 0x1000, 0x1000, 0x1000, 0x0200, 0x0200, 0x1000),
        # PT_DYNAMIC
        struct.pack(
            "<IIQQQQQQ", 2, 6, 0x1000, 0x1000, 0x1000, len(dynamic_bytes), len(dynamic_bytes), 8
        ),
        # PT_GNU_STACK (RW=6 for NX, RWE=7 for no-NX)
        struct.pack("<IIQQQQQQ", 0x6474E551, 6 if hardened else 7, 0, 0, 0, 0, 0, 16),
    ]
    if hardened:
        # PT_GNU_RELRO covering 0x1000..0x2000
        phdrs.append(
            struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000, 1)
        )

    shoff = 0x2100
    shdrs = [
        b"\x00" * 64,  # SHT_NULL
        # .dynstr (SHT_STRTAB=3, SHF_ALLOC=2)
        struct.pack("<IIQQQQIIQQ", sh_dynstr, 3, 2, 0x0200, 0x0200, len(dynstr), 0, 0, 1, 0),
        # .dynsym (SHT_DYNSYM=11, link=1=.dynstr, info=1, entsize=24)
        struct.pack("<IIQQQQIIQQ", sh_dynsym, 11, 2, 0x0300, 0x0300, len(dynsym), 1, 1, 8, 24),
        # .hash (SHT_HASH=5, link=2=.dynsym, entsize=4)
        struct.pack("<IIQQQQIIQQ", sh_hash, 5, 2, 0x0400, 0x0400, len(hash_sec), 2, 0, 4, 4),
        # .dynamic (SHT_DYNAMIC=6, SHF_WRITE|SHF_ALLOC=3, link=1=.dynstr, entsize=16)
        struct.pack(
            "<IIQQQQIIQQ", sh_dynamic, 6, 3, 0x1000, 0x1000, len(dynamic_bytes), 1, 0, 8, 16
        ),
        # .shstrtab (SHT_STRTAB=3)
        struct.pack("<IIQQQQIIQQ", sh_shstr, 3, 0, 0, 0x2000, len(shstr), 0, 0, 1, 0),
    ]

    buf = bytearray(shoff + len(shdrs) * 64)
    # ELF64 ET_DYN header
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        e_ident,
        3,  # ET_DYN
        machine,
        1,  # EV_CURRENT
        0,  # e_entry
        64,  # e_phoff
        shoff,  # e_shoff
        0,
        64,  # e_ehsize
        56,  # e_phentsize
        len(phdrs),  # e_phnum
        64,  # e_shentsize
        len(shdrs),  # e_shnum
        5,  # e_shstrndx
    )
    for i, ph in enumerate(phdrs):
        buf[64 + i * 56 : 64 + (i + 1) * 56] = ph
    buf[0x0200 : 0x0200 + len(dynstr)] = dynstr
    buf[0x0300 : 0x0300 + len(dynsym)] = dynsym
    buf[0x0400 : 0x0400 + len(hash_sec)] = hash_sec
    buf[0x1000 : 0x1000 + len(dynamic_bytes)] = dynamic_bytes
    buf[0x2000 : 0x2000 + len(shstr)] = shstr
    for i, sh in enumerate(shdrs):
        buf[shoff + i * 64 : shoff + (i + 1) * 64] = sh
    return bytes(buf)


def _ephemeral_cert(*, common_name: str, org: str) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    # Ephemeral test-only self-signed certificate; private key is never saved or committed.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ]
    )
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _sign_v1(
    entries: dict[str, bytes], key: rsa.RSAPrivateKey, cert: x509.Certificate
) -> dict[str, bytes]:
    manifest_lines = ["Manifest-Version: 1.0", "Created-By: attacksurf-fixture", ""]
    for name in sorted(entries):
        digest = base64.b64encode(hashlib.sha256(entries[name]).digest()).decode("ascii")
        manifest_lines.extend([f"Name: {name}", f"SHA-256-Digest: {digest}", ""])
    manifest_bytes = "\r\n".join(manifest_lines).encode("utf-8")

    mf_digest = base64.b64encode(hashlib.sha256(manifest_bytes).digest()).decode("ascii")
    sf_lines = [
        "Signature-Version: 1.0",
        "Created-By: attacksurf-fixture",
        f"SHA-256-Digest-Manifest: {mf_digest}",
        "",
    ]
    sf_bytes = "\r\n".join(sf_lines).encode("utf-8")

    pkcs7_der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(sf_bytes)
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    )
    return {
        "META-INF/MANIFEST.MF": manifest_bytes,
        "META-INF/CERT.SF": sf_bytes,
        "META-INF/CERT.RSA": pkcs7_der,
    }


def _add_v2_signing_block(
    zip_bytes: bytes, key: rsa.RSAPrivateKey, cert: x509.Certificate
) -> bytes:
    """Insert an APK Signature Scheme v2 Signing Block before the Central Directory."""
    eocd_idx = zip_bytes.rfind(b"PK\x05\x06")
    assert eocd_idx >= 0
    cd_size, cd_offset = struct.unpack_from("<II", zip_bytes, eocd_idx + 12)
    contents = zip_bytes[:cd_offset]
    cd = zip_bytes[cd_offset : cd_offset + cd_size]
    eocd = bytearray(zip_bytes[eocd_idx:])

    cert_der = cert.public_bytes(serialization.Encoding.DER)
    pub_der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    # Digest placeholder over contents (Android APK v2 chunked SHA-256 over 1 MiB chunk)
    chunk_digest = hashlib.sha256(b"\xa5" + struct.pack("<I", len(contents)) + contents).digest()
    top_digest = hashlib.sha256(b"\x5a\x01\x00\x00\x00" + chunk_digest).digest()

    alg_id = 0x0103  # RSA_PKCS1_V1_5_WITH_SHA256
    digest_item = struct.pack("<II", alg_id, len(top_digest)) + top_digest
    digests_vec = struct.pack("<I", len(digest_item)) + digest_item
    certs_vec = struct.pack("<I", len(cert_der)) + cert_der
    attrs_vec = b""

    signed_data = (
        struct.pack("<I", len(digests_vec))
        + digests_vec
        + struct.pack("<I", len(certs_vec))
        + certs_vec
        + struct.pack("<I", len(attrs_vec))
        + attrs_vec
    )
    sig_bytes = key.sign(signed_data, padding.PKCS1v15(), hashes.SHA256())
    sig_item = struct.pack("<II", alg_id, len(sig_bytes)) + sig_bytes
    sigs_vec = struct.pack("<I", len(sig_item)) + sig_item

    signer = (
        struct.pack("<I", len(signed_data))
        + signed_data
        + struct.pack("<I", len(sigs_vec))
        + sigs_vec
        + struct.pack("<I", len(pub_der))
        + pub_der
    )
    signers_seq = struct.pack("<I", len(signer)) + signer
    v2_value = struct.pack("<I", len(signers_seq)) + signers_seq

    kv_pair = struct.pack("<QI", 4 + len(v2_value), 0x7109871A) + v2_value
    block_size = 8 + len(kv_pair) + 8 + 16
    pad_len = (4096 - (block_size % 4096)) % 4096
    if pad_len < 12:
        pad_len += 4096
    verity_pad = struct.pack("<QI", 4 + (pad_len - 12), 0x42726577) + b"\x00" * (pad_len - 12)

    inner = kv_pair + verity_pad
    total_after_first_len = len(inner) + 8 + 16
    sig_block = (
        struct.pack("<Q", total_after_first_len)
        + inner
        + struct.pack("<Q", total_after_first_len)
        + b"APK Sig Block 42"
    )

    new_cd_offset = len(contents) + len(sig_block)
    struct.pack_into("<I", eocd, 16, new_cd_offset)
    return contents + sig_block + cd + bytes(eocd)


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


def build_minimal_dex(type_descriptors: Sequence[str]) -> bytes:
    """Build a minimal valid little-endian DEX 035 file with `string_ids` and `type_ids`."""
    header_size = 112
    sorted_strings = sorted(dict.fromkeys(type_descriptors))
    string_ids_size = len(sorted_strings)
    type_ids_size = len(sorted_strings)
    string_ids_off = header_size
    type_ids_off = string_ids_off + string_ids_size * 4
    data_off = type_ids_off + type_ids_size * 4

    string_offsets: list[int] = []
    string_data = bytearray()
    for text in sorted_strings:
        string_offsets.append(data_off + len(string_data))
        utf8 = text.encode("utf-8")
        string_data.extend(_encode_uleb128(len(text)))
        string_data.extend(utf8)
        string_data.append(0)

    while (data_off + len(string_data)) % 4 != 0:
        string_data.append(0)

    file_size = data_off + len(string_data)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, file_size)
    struct.pack_into("<I", header, 36, header_size)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<2I", header, 56, string_ids_size, string_ids_off)
    struct.pack_into("<2I", header, 64, type_ids_size, type_ids_off)
    struct.pack_into("<2I", header, 104, len(string_data), data_off)

    string_ids_bytes = (
        struct.pack(f"<{string_ids_size}I", *string_offsets) if string_offsets else b""
    )
    type_ids_bytes = (
        struct.pack(f"<{type_ids_size}I", *range(type_ids_size)) if type_ids_size else b""
    )
    return bytes(header) + string_ids_bytes + type_ids_bytes + bytes(string_data)


def _encode_proto_bytes(field_num: int, payload: bytes) -> bytes:
    tag = (field_num << 3) | 2
    return _encode_uleb128(tag) + _encode_uleb128(len(payload)) + payload


def build_app_dependencies_pb(libraries: Sequence[tuple[str, str, str]]) -> bytes:
    """Build a minimal `android.bundle.AppDependencies` protobuf with `MavenLibrary` entries."""
    out = bytearray()
    for group_id, artifact_id, version in libraries:
        maven_msg = (
            _encode_proto_bytes(1, group_id.encode("utf-8"))
            + _encode_proto_bytes(2, artifact_id.encode("utf-8"))
            + _encode_proto_bytes(5, version.encode("utf-8"))
        )
        lib_msg = _encode_proto_bytes(1, maven_msg)
        out.extend(_encode_proto_bytes(1, lib_msg))
    return bytes(out)


def _build_apk(
    out_path: Path,
    *,
    entries: dict[str, bytes],
    key: rsa.RSAPrivateKey,
    cert: x509.Certificate,
    v1: bool,
    v2: bool,
) -> None:
    all_entries = dict(entries)
    if v1:
        all_entries.update(_sign_v1(entries, key, cert))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(all_entries):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            zf.writestr(info, all_entries[name])
    data = buf.getvalue()
    if v2:
        data = _add_v2_signing_block(data, key, cert)
    out_path.write_bytes(data)


def main() -> None:
    debug_key, debug_cert = _ephemeral_cert(common_name="Android Debug", org="Android")
    release_key, release_cert = _ephemeral_cert(common_name="Acme Release", org="Acme Corp")

    so_arm64_unhardened = build_elf64_so(machine=0xB7, hardened=False)
    so_arm64_hardened = build_elf64_so(machine=0xB7, hardened=True)
    so_x86_64_hardened = build_elf64_so(machine=0x3E, hardened=True)

    # 1. Vulnerable APK: triggers all 9 binary.android.* rules + per-ABI .so hardening + deep links.
    vuln_manifest = encode_axml(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.acme.vulnerable"
            android:versionCode="1"
            android:versionName="1.0.0">
            <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="27" />
            <uses-permission android:name="android.permission.INTERNET" />
            <uses-permission android:name="android.permission.CAMERA" />
            <uses-permission android:name="android.permission.READ_CONTACTS" />
            <application
                android:debuggable="true"
                android:allowBackup="true"
                android:usesCleartextTraffic="true"
                android:networkSecurityConfig="@0x7f010000">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
                <activity
                    android:name=".DeepLinkActivity"
                    android:exported="true"
                    android:permission="com.acme.PERM">
                    <intent-filter android:autoVerify="true">
                        <action android:name="android.intent.action.VIEW" />
                        <category android:name="android.intent.category.DEFAULT" />
                        <category android:name="android.intent.category.BROWSABLE" />
                        <data android:scheme="https" android:host="app.acme.example" />
                    </intent-filter>
                    <intent-filter>
                        <action android:name="android.intent.action.VIEW" />
                        <category android:name="android.intent.category.DEFAULT" />
                        <category android:name="android.intent.category.BROWSABLE" />
                        <data
                            android:scheme="http"
                            android:host="cdn.thirdparty.org"
                            android:port="8080" />
                    </intent-filter>
                </activity>
                <service android:name=".SyncService" android:exported="true" />
                <provider android:name=".DataProvider" android:exported="true" />
                <receiver
                    android:name=".ProtectedReceiver"
                    android:exported="true"
                    android:permission="com.acme.PERM" />
                <service android:name=".InternalService" android:exported="false" />
                <service
                    android:name=".DisabledService"
                    android:enabled="false"
                    android:exported="true" />
            </application>
        </manifest>"""
    )
    vuln_nsc = encode_axml(
        """<network-security-config>
            <base-config cleartextTrafficPermitted="true">
                <trust-anchors>
                    <certificates src="system" />
                    <certificates src="user" />
                </trust-anchors>
            </base-config>
        </network-security-config>"""
    )
    _build_apk(
        OUT_DIR / "apk_vulnerable.apk",
        entries={
            "AndroidManifest.xml": vuln_manifest,
            "resources.arsc": build_arsc_xml_entry(
                "com.acme.vulnerable", "res/xml/network_security_config.xml"
            ),
            "res/xml/network_security_config.xml": vuln_nsc,
            "classes.dex": b"dex\n035\x00",
            "lib/arm64-v8a/libunhardened.so": so_arm64_unhardened,
            "lib/x86_64/libhardened.so": so_x86_64_hardened,
        },
        key=debug_key,
        cert=debug_cert,
        v1=True,
        v2=False,
    )

    # 2. Hardened APK: 0 binary.android.* findings + 0 binary.hardening.* findings.
    hardened_manifest = encode_axml(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.acme.hardened"
            android:versionCode="10"
            android:versionName="2.1.0">
            <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
            <uses-permission android:name="android.permission.INTERNET" />
            <application
                android:debuggable="false"
                android:allowBackup="false"
                android:usesCleartextTraffic="false"
                android:networkSecurityConfig="@0x7f010000">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
                <service android:name=".PrivateService" android:exported="false" />
            </application>
        </manifest>"""
    )
    hardened_nsc = encode_axml(
        """<network-security-config>
            <base-config cleartextTrafficPermitted="false">
                <trust-anchors>
                    <certificates src="system" />
                </trust-anchors>
            </base-config>
            <debug-overrides>
                <trust-anchors>
                    <certificates src="user" />
                </trust-anchors>
            </debug-overrides>
        </network-security-config>"""
    )
    _build_apk(
        OUT_DIR / "apk_hardened.apk",
        entries={
            "AndroidManifest.xml": hardened_manifest,
            "resources.arsc": build_arsc_xml_entry(
                "com.acme.hardened", "res/xml/network_security_config.xml"
            ),
            "res/xml/network_security_config.xml": hardened_nsc,
            "classes.dex": b"dex\n035\x00",
            "lib/arm64-v8a/libhardened.so": so_arm64_hardened,
        },
        key=release_key,
        cert=release_cert,
        v1=False,
        v2=True,
    )

    # 3. Domain-scoped NSC APK: v1+v2 release signed, plain XML NSC for one domain.
    domain_manifest = encode_axml(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.acme.domainnsc"
            android:versionCode="2"
            android:versionName="1.2.0">
            <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
            <uses-permission android:name="android.permission.INTERNET" />
            <application
                android:debuggable="false"
                android:allowBackup="false"
                android:networkSecurityConfig="@xml/nsc_domains">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
            </application>
        </manifest>"""
    )
    domain_nsc = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b"<network-security-config>"
        b'<base-config cleartextTrafficPermitted="false">'
        b'<trust-anchors><certificates src="system" /></trust-anchors>'
        b"</base-config>"
        b'<domain-config cleartextTrafficPermitted="true">'
        b'<domain includeSubdomains="true">legacy.acme.example</domain>'
        b'<trust-anchors><certificates src="user" /></trust-anchors>'
        b"</domain-config>"
        b"</network-security-config>"
    )
    _build_apk(
        OUT_DIR / "apk_domain_nsc.apk",
        entries={
            "AndroidManifest.xml": domain_manifest,
            "res/xml/nsc_domains.xml": domain_nsc,
            "classes.dex": b"dex\n035\x00",
        },
        key=release_key,
        cert=release_cert,
        v1=True,
        v2=True,
    )

    # 4. SDK inventory & vulnerable library APK (#106): OkHttp 4.9.1 + Gradle + trackers.
    sdks_manifest = encode_axml(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.acme.sdks"
            android:versionCode="3"
            android:versionName="1.4.0">
            <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
            <uses-permission android:name="android.permission.INTERNET" />
            <application
                android:debuggable="false"
                android:allowBackup="false"
                android:usesCleartextTraffic="false">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
            </application>
        </manifest>"""
    )
    sdks_dex = build_minimal_dex(
        [
            "Lokhttp3/OkHttpClient;",
            "Lcom/google/firebase/analytics/FirebaseAnalytics;",
            "Lcom/appsflyer/AppsFlyerLib;",
            "Lcom/google/android/gms/ads/MobileAds;",
            "Lretrofit2/Retrofit;",
        ]
    )
    sdks_deps_pb = build_app_dependencies_pb(
        [
            ("com.squareup.retrofit2", "retrofit", "2.9.0"),
            ("com.google.code.gson", "gson", "2.10.1"),
        ]
    )
    _build_apk(
        OUT_DIR / "apk_sdks.apk",
        entries={
            "AndroidManifest.xml": sdks_manifest,
            "classes.dex": sdks_dex,
            "META-INF/com.squareup.okhttp3_okhttp.version": b"4.9.1\n",
            "META-INF/androidx.core_core.version": b"1.12.0\n",
            "META-INF/com/android/build/gradle/app-metadata.properties": (
                b"appMetadataVersion=1.1\nandroidGradlePluginVersion=8.3.1\n"
            ),
            "BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb": sdks_deps_pb,
            "play-services-ads.properties": b"version=22.6.0\nclient=play-services-ads\n",
        },
        key=release_key,
        cert=release_cert,
        v1=False,
        v2=True,
    )


if __name__ == "__main__":
    main()
