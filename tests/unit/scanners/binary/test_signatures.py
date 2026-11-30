"""Unit tests for the sandbox native-binary signature extractor (#104)."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[4]
SIGNATURES_PATH = ROOT / "sandbox" / "images" / "binary-native" / "signatures.py"


def _load_signatures() -> ModuleType:
    spec = importlib.util.spec_from_file_location("binary_native_signatures", SIGNATURES_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


S = _load_signatures()


@pytest.mark.parametrize(
    ("payload", "expected_name", "expected_version"),
    [
        (b"OpenSSL 1.0.2k  26 Jan 2017\x00", "openssl", "1.0.2k"),
        (b"OpenSSL 1.0.2k-fips  26 Jan 2017\x00", "openssl", "1.0.2k"),
        (b"OpenSSL 3.0.13 30 Jan 2024\x00", "openssl", "3.0.13"),
        (b"inflate 1.2.11 Copyright 1995-2017 Mark Adler\x00", "zlib", "1.2.11"),
        (b"inflate 1.3 Copyright 1995-2023 Mark Adler\x00", "zlib", "1.3"),
        (b"deflate 1.3 Copyright 1995-2023 Jean-loup Gailly\x00", "zlib", "1.3"),
        (b"deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly\x00", "zlib", "1.2.13"),
        (b"libcurl/7.88.1 OpenSSL/3.0.11\x00", "curl", "7.88.1"),
        (b"SQLite version 3.45.1\x00", "sqlite", "3.45.1"),
        (b"libpng version 1.6.37 - October 15, 2019\x00", "libpng", "1.6.37"),
        (b"BusyBox v1.36.1 (2023-05-18 14:00:00 UTC)\x00", "busybox", "1.36.1"),
        (b"expat_2.5.0\x00", "expat", "2.5.0"),
        (b"libssh2/1.10.0\x00", "libssh2", "1.10.0"),
        (b"libxml2 version: 2.9.14\x00", "libxml2", "2.9.14"),
        (b"LIBTIFF, Version 4.5.1\x00", "libtiff", "4.5.1"),
        (b"nghttp2/1.58.0\x00", "nghttp2", "1.58.0"),
    ],
)
def test_embedded_signatures_extract_expected_component_and_version(
    tmp_path: Path, payload: bytes, expected_name: str, expected_version: str
) -> None:
    target = tmp_path / "bin"
    target.write_bytes(b"\x00" * 64 + payload + b"\x00" * 64)

    found = S.extract_components_from_file(target)

    assert [
        (item["name"], item["version"], item["source"])
        for item in found
        if item["name"] == expected_name
    ] == [(expected_name, expected_version, "embedded_string")]


def test_embedded_extraction_handles_chunk_boundary_overlap(tmp_path: Path) -> None:
    banner = b"OpenSSL 1.0.2u  20 Dec 2018\x00"
    split_prefix = b"OpenSSL 1.0.2"
    target = tmp_path / "boundary"
    # Chunk 1 ends right after "OpenSSL 1.0.2" with "u..." in chunk 2.
    pad = S.CHUNK_BYTES - len(split_prefix)
    target.write_bytes((b"\x00" * pad) + banner + (b"\x00" * 64))

    found = S.extract_components_from_file(target)

    assert [(item["name"], item["version"]) for item in found] == [("openssl", "1.0.2u")]

    # A banner ending cleanly at true EOF still matches.
    eof_target = tmp_path / "at_eof"
    eof_target.write_bytes((b"A" * 16) + b"OpenSSL 1.0.2k")
    eof_found = S.extract_components_from_file(eof_target, chunk_bytes=20, overlap_bytes=16)
    assert [(item["name"], item["version"]) for item in eof_found] == [("openssl", "1.0.2k")]


def test_library_extraction_distinguishes_full_soname_from_abi_soname() -> None:
    extracted = S.extract_components_from_libraries(
        [
            (
                "libssl.so.1.0.0",
                [
                    "libcrypto.so.1.0.0",
                    "libssl.so.1.0.2",
                    "libz.so.1.2.11",
                    "libcurl.so.4.8.0",
                    "libpng16.so.16.39.0",
                    "/usr/lib/libsqlite3.dylib",
                    "zlib1.dll",
                ],
            )
        ]
    )
    summary = {(c["name"], c["version"], c["source"]) for c in extracted}
    # OpenSSL ABI SONAMEs (e.g. 1.0.0 from SHLIB_VERSION_NUMBER) must stay unversioned imports.
    assert ("openssl", None, "import") in summary
    assert not any(c["name"] == "openssl" and c["version"] is not None for c in extracted)
    assert ("zlib", "1.2.11", "soname") in summary
    # Libtool ABI versions must stay unversioned imports, not fake upstream versions.
    assert ("curl", None, "import") in summary
    assert ("libpng", None, "import") in summary
    assert ("sqlite", None, "import") in summary
    assert ("zlib", None, "import") in summary


def test_merge_components_prefers_embedded_drops_unversioned_and_caps() -> None:
    embedded = [
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": "1.0.2u",
            "source": "embedded_string",
            "evidence": "OpenSSL 1.0.2u",
        }
    ]
    imported = [
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": None,
            "source": "import",
            "evidence": "soname:libssl.so.1.0.0",
        },
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": None,
            "source": "import",
            "evidence": "import:libcrypto.so.1.1",
        },
        {
            "name": "curl",
            "display_name": "libcurl",
            "version": None,
            "source": "import",
            "evidence": "import:libcurl.so.4",
        },
    ]

    merged = S.merge_components(embedded, imported)

    assert merged == [
        {
            "name": "curl",
            "display_name": "libcurl",
            "version": None,
            "source": "import",
            "evidence": "import:libcurl.so.4",
        },
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": "1.0.2u",
            "source": "embedded_string",
            "evidence": "OpenSSL 1.0.2u",
        },
    ]


def test_embedded_extraction_bounds_repeated_anchors(tmp_path: Path) -> None:
    target = tmp_path / "noisy"
    noise = (
        b"OpenSSL invalid-version " * (S.MAX_ANCHOR_EVALS_PER_SIG + 50)
    ) + b"OpenSSL 1.0.2k\x00"
    target.write_bytes(noise)

    found = S.extract_components_from_file(target)

    # Stopped at anchor evaluation ceiling before reaching the tail banner.
    assert found == []
