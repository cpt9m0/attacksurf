"""Generate minimal deterministic synthetic unsigned iOS IPA fixtures for #107.

Run from the repository root:
    uv run python tests/fixtures/binary_ios/build_ipas.py

Every fixture is synthetic and unsigned (ephemeral test-only self-signed X.509 certificates are
generated in memory solely to populate CMS `embedded.mobileprovision` test blobs; private keys
are never saved or committed).
"""

import datetime
import plistlib
import struct
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

OUT_DIR = Path(__file__).resolve().parent
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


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


def _make_test_cert_der(common_name: str) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AttackSurf Test"),
        ]
    )
    not_before = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(not_before)
        .not_valid_after(not_before + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def make_cms_mobileprovision(
    plist_data: dict[str, object], *, ber_indefinite: bool = False
) -> bytes:
    """Wrap plist XML bytes in a synthetic DER or BER-indefinite CMS SignedData envelope."""
    xml_bytes = plistlib.dumps(plist_data, fmt=plistlib.FMT_XML)
    digest_alg = _der_seq(_der_oid("2.16.840.1.101.3.4.2.1"), b"\x05\x00")
    if ber_indefinite:
        mid = len(xml_bytes) // 2
        chunked = _der_tlv(0x04, xml_bytes[:mid]) + _der_tlv(0x04, xml_bytes[mid:])
        econtent_body = b"\x24\x80" + chunked + b"\x00\x00"
        econtent_ctx = b"\xa0\x80" + econtent_body + b"\x00\x00"
        encap = _der_seq(_der_oid("1.2.840.113549.1.7.1"), econtent_ctx)
        signed_data = (
            b"\x30\x80"
            + _der_tlv(0x02, b"\x01")
            + _der_set(digest_alg)
            + encap
            + _der_set()
            + b"\x00\x00"
        )
        return _der_seq(_der_oid("1.2.840.113549.1.7.2"), b"\xa0\x80" + signed_data + b"\x00\x00")

    encap = _der_seq(
        _der_oid("1.2.840.113549.1.7.1"),
        _der_tlv(0xA0, _der_tlv(0x04, xml_bytes)),
    )
    signed_data = _der_seq(
        _der_tlv(0x02, b"\x01"),
        _der_set(digest_alg),
        encap,
        _der_set(),
    )
    return _der_seq(_der_oid("1.2.840.113549.1.7.2"), _der_tlv(0xA0, signed_data))


def _make_superblob(
    *,
    runtime: bool = False,
    entitlements: dict[str, object] | None = None,
) -> bytes:
    flags = 0x00010000 if runtime else 0
    ident = b"com.acme.ios.test\0"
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
    if entitlements is not None:
        ent = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)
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
    file_type: int = 2,  # MH_EXECUTE=2, MH_DYLIB=6
    pie: bool = True,
    signed: bool = False,
    runtime: bool = False,
    entitlements: dict[str, object] | None = None,
    crypt_id: int = 0,
) -> bytes:
    flags = 0x00200000 if (pie and file_type == 2) else 0
    cmds = bytearray()
    ncmds = 0
    seg_text = struct.pack(
        "<II16sQQQQIIII", 0x19, 72, b"__TEXT", 0x100000000, 0x2000, 0, 0x2000, 7, 5, 0, 0
    )
    cmds.extend(seg_text)
    ncmds += 1
    if crypt_id != 0:
        # LC_ENCRYPTION_INFO_64 (0x2C)
        cmds.extend(struct.pack("<IIIIII", 0x2C, 24, 0x1000, 0x1000, crypt_id, 0))
        ncmds += 1
    sig_blob = b""
    if signed:
        sig_blob = _make_superblob(runtime=runtime, entitlements=entitlements)
        seg_linkedit = struct.pack(
            "<II16sQQQQIIII",
            0x19,
            72,
            b"__LINKEDIT",
            0x100002000,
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
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 0, file_type, ncmds, len(cmds), flags, 0)
    return (hdr + bytes(cmds) + sig_blob).ljust(0x2000, b"\0")


def _write_ipa(path: Path, entries: list[tuple[str, bytes]]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_DATE)
            info.external_attr = 0o100644 << 16
            zf.writestr(info, data)


def build_vulnerable_ipa() -> None:
    cert_der = _make_test_cert_der("iPhone Developer: AttackSurf Synthetic")
    info_plist: dict[str, object] = {
        "CFBundleIdentifier": "com.acme.vulnapp",
        "CFBundleName": "VulnApp",
        "CFBundleDisplayName": "VulnApp",
        "CFBundleExecutable": "VulnApp",
        "CFBundleVersion": "10",
        "CFBundleShortVersionString": "1.2.0",
        "MinimumOSVersion": "13.0",
        "DTPlatformName": "iphoneos",
        "DTSDKName": "iphoneos17.0",
        "UIDeviceFamily": [1, 2],
        "NSCameraUsageDescription": "Scan QR codes",
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSExceptionDomains": {
                "legacy.acme.example": {
                    "NSIncludesSubdomains": True,
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                    "NSExceptionMinimumTLSVersion": "TLSv1.0",
                }
            },
        },
        "CFBundleURLTypes": [
            {
                "CFBundleURLName": "com.acme.vulnapp",
                "CFBundleTypeRole": "Editor",
                "CFBundleURLSchemes": ["vulnapp", "acme-pay", "https"],
            }
        ],
    }
    mobileprovision: dict[str, object] = {
        "Name": "VulnApp Dev Profile",
        "AppIDName": "Acme VulnApp",
        "TeamName": "Acme Test Team",
        "TeamIdentifier": ["ABCDE12345"],
        "UUID": "00000000-0000-4000-8000-000000000107",
        "CreationDate": datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
        "ExpirationDate": datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC),
        "ProvisionedDevices": ["00008030-0000000000000001"],
        "DeveloperCertificates": [cert_der],
        "Entitlements": {
            "application-identifier": "ABCDE12345.com.acme.vulnapp",
            "get-task-allow": True,
            "com.apple.developer.associated-domains": [
                "applinks:app.acme.example",
                "webcredentials:*.thirdparty.org",
            ],
        },
    }
    openssl_plist = {
        "CFBundleIdentifier": "org.openssl.OpenSSL",
        "CFBundleName": "OpenSSL",
        "CFBundleExecutable": "OpenSSL",
        "CFBundleShortVersionString": "1.0.2k",
        "CFBundleVersion": "1.0.2k",
    }
    acmekit_plist = {
        "CFBundleIdentifier": "com.acme.AcmeKit",
        "CFBundleName": "AcmeKit",
        "CFBundleExecutable": "AcmeKit",
        "CFBundleShortVersionString": "2.4.0",
        "CFBundleVersion": "240",
    }
    _write_ipa(
        OUT_DIR / "ipa_vulnerable.ipa",
        [
            ("Payload/VulnApp.app/Info.plist", plistlib.dumps(info_plist, fmt=plistlib.FMT_XML)),
            ("Payload/VulnApp.app/VulnApp", make_macho(pie=False, signed=False)),
            (
                "Payload/VulnApp.app/embedded.mobileprovision",
                make_cms_mobileprovision(mobileprovision),
            ),
            (
                "Payload/VulnApp.app/Frameworks/OpenSSL.framework/Info.plist",
                plistlib.dumps(openssl_plist, fmt=plistlib.FMT_XML),
            ),
            (
                "Payload/VulnApp.app/Frameworks/OpenSSL.framework/OpenSSL",
                make_macho(file_type=6, pie=False, signed=False),
            ),
            (
                "Payload/VulnApp.app/Frameworks/AcmeKit.framework/Info.plist",
                plistlib.dumps(acmekit_plist, fmt=plistlib.FMT_XML),
            ),
            (
                "Payload/VulnApp.app/Frameworks/AcmeKit.framework/AcmeKit",
                make_macho(file_type=6, pie=False, signed=True),
            ),
        ],
    )


def build_hardened_ipa() -> None:
    cert_der = _make_test_cert_der("iPhone Distribution: AttackSurf Synthetic")
    info_plist: dict[str, object] = {
        "CFBundleIdentifier": "com.acme.safeapp",
        "CFBundleName": "SafeApp",
        "CFBundleDisplayName": "SafeApp",
        "CFBundleExecutable": "SafeApp",
        "CFBundleVersion": "42",
        "CFBundleShortVersionString": "3.0.1",
        "MinimumOSVersion": "16.0",
        "DTPlatformName": "iphoneos",
        "DTSDKName": "iphoneos17.0",
        "UIDeviceFamily": [1],
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": False,
            "NSExceptionDomains": {
                "localhost": {
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                }
            },
        },
    }
    mobileprovision: dict[str, object] = {
        "Name": "SafeApp App Store Profile",
        "AppIDName": "Acme SafeApp",
        "TeamName": "Acme Test Team",
        "TeamIdentifier": ["ABCDE12345"],
        "UUID": "00000000-0000-4000-8000-000000000108",
        "CreationDate": datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
        "ExpirationDate": datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC),
        "DeveloperCertificates": [cert_der],
        "Entitlements": {
            "application-identifier": "ABCDE12345.com.acme.safeapp",
            "get-task-allow": False,
        },
    }
    acmekit_plist = {
        "CFBundleIdentifier": "com.acme.AcmeKit",
        "CFBundleName": "AcmeKit",
        "CFBundleExecutable": "AcmeKit",
        "CFBundleShortVersionString": "3.1.0",
        "CFBundleVersion": "310",
    }
    _write_ipa(
        OUT_DIR / "ipa_hardened.ipa",
        [
            ("Payload/SafeApp.app/Info.plist", plistlib.dumps(info_plist, fmt=plistlib.FMT_BINARY)),
            (
                "Payload/SafeApp.app/SafeApp",
                make_macho(
                    pie=True,
                    signed=True,
                    entitlements={"get-task-allow": False},
                ),
            ),
            (
                "Payload/SafeApp.app/embedded.mobileprovision",
                make_cms_mobileprovision(mobileprovision),
            ),
            (
                "Payload/SafeApp.app/Frameworks/AcmeKit.framework/Info.plist",
                plistlib.dumps(acmekit_plist, fmt=plistlib.FMT_BINARY),
            ),
            (
                "Payload/SafeApp.app/Frameworks/AcmeKit.framework/AcmeKit",
                make_macho(file_type=6, pie=False, signed=True),
            ),
        ],
    )


def build_encrypted_ipa() -> None:
    info_plist: dict[str, object] = {
        "CFBundleIdentifier": "com.acme.encapp",
        "CFBundleName": "EncApp",
        "CFBundleDisplayName": "EncApp",
        "CFBundleExecutable": "EncApp",
        "CFBundleVersion": "1",
        "CFBundleShortVersionString": "1.0.0",
        "MinimumOSVersion": "16.0",
        "DTPlatformName": "iphoneos",
        "DTSDKName": "iphoneos17.0",
        "UIDeviceFamily": [1],
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
    }
    _write_ipa(
        OUT_DIR / "ipa_encrypted.ipa",
        [
            ("Payload/EncApp.app/Info.plist", plistlib.dumps(info_plist, fmt=plistlib.FMT_XML)),
            (
                "Payload/EncApp.app/EncApp",
                make_macho(
                    pie=True,
                    signed=True,
                    crypt_id=1,
                    entitlements={
                        "get-task-allow": True,
                        "com.apple.developer.associated-domains": ["applinks:secure.acme.example"],
                    },
                ),
            ),
        ],
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    build_vulnerable_ipa()
    build_hardened_ipa()
    build_encrypted_ipa()


if __name__ == "__main__":
    main()
