"""Generate minimal deterministic PE and Mach-O binary fixtures for #102.

Run from the repository root:
    uv run python tests/fixtures/binary_native/build_pe_macho.py
"""

import datetime
import plistlib
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

OUT_DIR = Path(__file__).resolve().parent


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    encoded = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_seq(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _der_tlv(0x31, b"".join(items))


def _der_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for val in parts[2:]:
        if val == 0:
            out.append(0)
            continue
        enc = []
        rem = val
        while rem:
            enc.append(rem & 0x7F)
            rem >>= 7
        for i in range(len(enc) - 1, 0, -1):
            out.append(enc[i] | 0x80)
        out.append(enc[0])
    return _der_tlv(0x06, bytes(out))


def _make_authenticode_pkcs7() -> bytes:
    # Ephemeral test-only self-signed certificate; private key is never saved or committed.
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attacksurf-test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    issuer_der = cert.issuer.public_bytes()

    spc_link = _der_tlv(0xA2, _der_tlv(0x80, b""))
    spc_pe_image_data = _der_seq(_der_tlv(0x03, b"\x00"), _der_tlv(0xA0, spc_link))
    spc_data = _der_seq(_der_oid("1.3.6.1.4.1.311.2.1.15"), spc_pe_image_data)
    alg_sha256 = _der_seq(_der_oid("2.16.840.1.101.3.4.2.1"), b"\x05\x00")
    digest_info = _der_seq(alg_sha256, _der_tlv(0x04, b"\x11" * 32))
    spc_indirect = _der_seq(spc_data, digest_info)

    encap_content_info = _der_seq(
        _der_oid("1.3.6.1.4.1.311.2.1.4"),
        _der_tlv(0xA0, spc_indirect),
    )
    issuer_and_serial = _der_seq(issuer_der, _der_tlv(0x02, b"\x01"))
    signer_info = _der_seq(
        _der_tlv(0x02, b"\x01"),
        issuer_and_serial,
        alg_sha256,
        _der_seq(_der_oid("1.2.840.113549.1.1.1"), b"\x05\x00"),
        _der_tlv(0x04, b"\x22" * 256),
    )
    signed_data = _der_seq(
        _der_tlv(0x02, b"\x01"),
        _der_set(alg_sha256),
        encap_content_info,
        _der_tlv(0xA0, cert_der),
        _der_set(signer_info),
    )
    return _der_seq(_der_oid("1.2.840.113549.1.7.2"), _der_tlv(0xA0, signed_data))


def make_pe(*, bits: int = 64, dll_chars: int = 0, signed: bool = False) -> bytes:
    lfanew = 0x80
    dos = bytearray(lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<L", dos, 0x3C, lfanew)
    is64 = bits == 64
    machine = 0x8664 if is64 else 0x014C
    opt_size = 0xF0 if is64 else 0xE0
    coff = struct.pack(
        "<4sHHIIIHH", b"PE\0\0", machine, 1, 0, 0, 0, opt_size, 0x0022 if is64 else 0x0102
    )
    opt = bytearray(opt_size)
    if is64:
        struct.pack_into(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            opt,
            0,
            0x20B,
            14,
            0,
            0x200,
            0,
            0,
            0x1000,
            0x1000,
            0x140000000,
            0x1000,
            0x200,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            0x2000,
            0x200,
            0,
            3,
            dll_chars,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
        dd_off = 112
    else:
        struct.pack_into(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            opt,
            0,
            0x10B,
            14,
            0,
            0x200,
            0,
            0,
            0x1000,
            0x1000,
            0x1000,
            0x400000,
            0x1000,
            0x200,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            0x2000,
            0x200,
            0,
            3,
            dll_chars,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
        dd_off = 96
    sec = struct.pack(
        "<8sIIIIIIHHI", b".text\0\0\0", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020
    )
    raw = bytearray(
        (bytes(dos) + coff + bytes(opt) + sec).ljust(0x200, b"\0") + b"\xc3".ljust(0x200, b"\0")
    )
    if signed:
        der = _make_authenticode_pkcs7()
        win_cert = struct.pack("<LHH", 8 + len(der), 0x0200, 0x0002) + der
        while len(win_cert) % 8:
            win_cert += b"\0"
        sec_off = len(raw)
        raw.extend(win_cert)
        struct.pack_into("<II", raw, lfanew + 24 + dd_off + 4 * 8, sec_off, len(win_cert))
    return bytes(raw)


def _make_superblob(*, runtime: bool = False, get_task_allow: bool = False) -> bytes:
    flags = 0x00010000 if runtime else 0
    ident = b"com.attacksurf.test\0"
    cd_hdr = (
        struct.pack(
            ">IIIIIIIIIIII",
            0xFADE0C02,
            44 + len(ident),
            0x20400,
            flags,
            44,
            0,
            0,
            0,
            0,
            0x0100020C,
            0,
            0,
        )
        + ident
    )
    blobs = [(0, cd_hdr)]
    if get_task_allow:
        ent = plistlib.dumps({"com.apple.security.get-task-allow": True})
        ent_blob = struct.pack(">II", 0xFADE7171, 8 + len(ent)) + ent
        blobs.append((5, ent_blob))
    header_size = 12 + 8 * len(blobs)
    total_size = header_size + sum(len(b) for _, b in blobs)
    sb = bytearray(struct.pack(">III", 0xFADE0CC0, total_size, len(blobs)))
    off = header_size
    for slot, blob in blobs:
        sb.extend(struct.pack(">II", slot, off))
        off += len(blob)
    for _, blob in blobs:
        sb.extend(blob)
    return bytes(sb)


def make_macho(
    *,
    cpu: int = 0x0100000C,
    pie: bool = True,
    signed: bool = False,
    runtime: bool = False,
    get_task_allow: bool = False,
) -> bytes:
    flags = 0x00200000 if pie else 0
    cmds = bytearray()
    ncmds = 0
    seg_text = struct.pack(
        "<II16sQQQQIIII", 0x19, 72, b"__TEXT", 0x100000000, 0x1000, 0, 0x1000, 7, 5, 0, 0
    )
    cmds.extend(seg_text)
    ncmds += 1
    sig_blob = b""
    if signed:
        sig_blob = _make_superblob(runtime=runtime, get_task_allow=get_task_allow)
        seg_linkedit = struct.pack(
            "<II16sQQQQIIII",
            0x19,
            72,
            b"__LINKEDIT",
            0x100001000,
            0x1000,
            0,
            0x1000,
            1,
            1,
            0,
            0,
        )
        cmds.extend(seg_linkedit)
        ncmds += 1
        data_off = 32 + len(cmds) + 16
        cmds.extend(struct.pack("<IIII", 0x1D, 16, data_off, len(sig_blob)))
        ncmds += 1
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 0, 2, ncmds, len(cmds), flags, 0)
    return (hdr + bytes(cmds) + sig_blob).ljust(0x1000, b"\0")


def make_fat(slices: list[tuple[int, bytes]]) -> bytes:
    offset = 0x1000
    table = bytearray()
    body = bytearray()
    for cpu, data in slices:
        padded = data.ljust(0x1000, b"\0")
        table.extend(struct.pack(">IIIII", cpu, 0, offset, len(data), 12))
        offset += len(padded)
        body.extend(padded)
    hdr = struct.pack(">II", 0xCAFEBABE, len(slices)) + bytes(table)
    return hdr.ljust(0x1000, b"\0") + bytes(body)


def main() -> None:
    fixtures: dict[str, bytes] = {
        "pe64_hardened.exe": make_pe(bits=64, dll_chars=0x4160, signed=True),
        "pe64_unhardened.exe": make_pe(bits=64, dll_chars=0, signed=False),
        "pe32_unhardened.exe": make_pe(bits=32, dll_chars=0, signed=False),
        "macho64_hardened": make_macho(pie=True, signed=True, runtime=True),
        "macho64_unhardened": make_macho(pie=False, signed=False),
        "macho64_signed_debug": make_macho(
            pie=True, signed=True, runtime=False, get_task_allow=True
        ),
        "macho_fat_mixed": make_fat(
            [
                (0x01000007, make_macho(cpu=0x01000007, pie=False, signed=False)),
                (0x0100000C, make_macho(cpu=0x0100000C, pie=True, signed=True, runtime=True)),
            ]
        ),
    }
    for name, content in fixtures.items():
        (OUT_DIR / name).write_bytes(content)


if __name__ == "__main__":
    main()
