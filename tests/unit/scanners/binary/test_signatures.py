"""Unit tests for the sandbox native-binary signature extractor (#104)."""

import ctypes
import ctypes.util
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

from attacksurf.config import ARTIFACT_MAX_BYTES_CEILING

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
        (b"SSH-2.0-libssh_0.10.6\x00", "libssh", "0.10.6"),
        (b"libssh-0.10.6\x00", "libssh", "0.10.6"),
        (b"Mbed TLS 3.5.1\x00", "mbedtls", "3.5.1"),
        (b"mbedtls 2.28.5\x00", "mbedtls", "2.28.5"),
        (b"libxml2 version: 2.9.14\x00", "libxml2", "2.9.14"),
        (b"LIBTIFF, Version 4.5.1\x00", "libtiff", "4.5.1"),
        (b"nghttp2/1.58.0\x00", "nghttp2", "1.58.0"),
        (
            b"GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3.18) stable release version 2.35.\n",
            "glibc",
            "2.35",
        ),
        (b"GNU C Library (GNU libc) stable release version 2.39.\n", "glibc", "2.39"),
        (b"GNU C Library (Debian GLIBC) stable release version 2.36.1.\n", "glibc", "2.36.1"),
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


def test_corroborated_standalone_sqlite_version_and_false_positive_guards(tmp_path: Path) -> None:
    sqlite_bin = tmp_path / "with_sqlite"
    sqlite_bin.write_bytes(b"SQLite format 3\x00...\x00sqlite_master\x00...\x003.45.1\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(sqlite_bin)
    ] == [("sqlite", "3.45.1", "embedded_string")]

    # Chunk boundary inside "\x003.45.1\x00" recovers cleanly without partial "3.4".
    split_bin = tmp_path / "sqlite_split"
    pad = 60
    split_bin.write_bytes(
        (b"A" * pad) + b"\x003.45.1\x00" + b"SQLite format 3\x00sqlite_master\x00"
    )
    assert [
        (c["name"], c["version"])
        for c in S.extract_components_from_file(split_bin, chunk_bytes=64, overlap_bytes=32)
    ] == [("sqlite", "3.45.1")]

    # Without SQLite corroborating strings, standalone "\x003.45.1\x00" must not match.
    unrelated = tmp_path / "unrelated"
    unrelated.write_bytes(b"\x003.45.1\x00\x003.10.12\x00")
    assert S.extract_components_from_file(unrelated) == []

    # OpenSSL's "3.0.13" version string alongside SQLite's "3.45.1" disambiguates cleanly.
    mixed = tmp_path / "mixed"
    mixed.write_bytes(b"OpenSSL 3.0.13\x003.0.13\x00SQLite format 3\x00sqlite_master\x003.45.1\x00")
    assert {(c["name"], c["version"]) for c in S.extract_components_from_file(mixed)} == {
        ("openssl", "3.0.13"),
        ("sqlite", "3.45.1"),
    }


def test_real_host_libsqlite3_extracts_exact_sqlite_version() -> None:
    lib_name = ctypes.util.find_library("sqlite3")
    maps_path = Path("/proc/self/maps")
    if not lib_name or not maps_path.is_file():
        pytest.skip("needs Linux libsqlite3 shared object and /proc/self/maps")
    lib = ctypes.CDLL(lib_name)
    lib.sqlite3_libversion.restype = ctypes.c_char_p
    raw_version = lib.sqlite3_libversion()
    assert isinstance(raw_version, bytes)
    expected_version = raw_version.decode("ascii")

    lib_path: Path | None = None
    for line in maps_path.read_text().splitlines():
        if "libsqlite3" in line and "/" in line:
            candidate = Path(line[line.index("/") :].strip())
            if candidate.is_file():
                lib_path = candidate
                break
    if lib_path is None:
        pytest.skip("loaded libsqlite3 shared object not found")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "sqlite"] == [
        ("sqlite", expected_version, "embedded_string")
    ]


def test_real_host_glibc_extracts_exact_version() -> None:
    lib_name = ctypes.util.find_library("c")
    maps_path = Path("/proc/self/maps")
    if not lib_name or not maps_path.is_file():
        pytest.skip("needs Linux libc shared object and /proc/self/maps")
    lib = ctypes.CDLL(lib_name)
    get_ver = getattr(lib, "gnu_get_libc_version", None)
    if get_ver is None:
        pytest.skip("host libc is not GNU C Library")
    get_ver.restype = ctypes.c_char_p
    raw_version = get_ver()
    assert isinstance(raw_version, bytes)
    expected_version = raw_version.decode("ascii")

    libc_path: Path | None = None
    for line in maps_path.read_text().splitlines():
        if "libc.so" in line and "/" in line:
            candidate = Path(line[line.index("/") :].strip())
            if candidate.is_file():
                libc_path = candidate
                break
    if libc_path is None:
        pytest.skip("loaded libc shared object not found")

    found = S.extract_components_from_file(libc_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "glibc"] == [
        ("glibc", expected_version, "embedded_string")
    ]


def test_corroborated_standalone_bzip2_release_strings_and_false_positive_guards(
    tmp_path: Path,
) -> None:
    bz_bin = tmp_path / "with_bzip2"
    bz_bin.write_bytes(b"BZ2_bzlibVersion\x001.0.8, 13-Jul-2019\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(bz_bin)
    ] == [("bzip2", "1.0.8", "embedded_string")]

    bz_106 = tmp_path / "with_bzip2_106"
    bz_106.write_bytes(b"bzip2\x001.0.6, 6-Sept-2010\x00")
    assert [(c["name"], c["version"]) for c in S.extract_components_from_file(bz_106)] == [
        ("bzip2", "1.0.6")
    ]

    split_bz = tmp_path / "bzip2_split"
    split_bz.write_bytes((b"A" * 56) + b"\x001.0.8, 13-Jul-2019\x00BZ2_bzlibVersion\x00")
    assert [
        (c["name"], c["version"])
        for c in S.extract_components_from_file(split_bz, chunk_bytes=64, overlap_bytes=48)
    ] == [("bzip2", "1.0.8")]

    unrelated = tmp_path / "unrelated_date"
    unrelated.write_bytes(b"\x001.0.8, 13-Jul-2019\x00")
    assert S.extract_components_from_file(unrelated) == []


def test_real_host_libbz2_extracts_exact_version() -> None:
    lib_name = ctypes.util.find_library("bz2")
    maps_path = Path("/proc/self/maps")
    if not lib_name or not maps_path.is_file():
        pytest.skip("needs Linux libbz2 shared object and /proc/self/maps")
    lib = ctypes.CDLL(lib_name)
    get_ver = getattr(lib, "BZ2_bzlibVersion", None)
    if get_ver is None:
        pytest.skip("BZ2_bzlibVersion symbol unavailable")
    get_ver.restype = ctypes.c_char_p
    raw_version = get_ver()
    assert isinstance(raw_version, bytes)
    expected_version = raw_version.decode("ascii").split(",", 1)[0].strip()

    bz_path: Path | None = None
    for line in maps_path.read_text().splitlines():
        if "libbz2" in line and "/" in line:
            candidate = Path(line[line.index("/") :].strip())
            if candidate.is_file():
                bz_path = candidate
                break
    if bz_path is None:
        pytest.skip("loaded libbz2 shared object not found")

    found = S.extract_components_from_file(bz_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "bzip2"] == [
        ("bzip2", expected_version, "embedded_string")
    ]


def _find_loaded_shared_object(soname_substring: str) -> Path:
    maps_path = Path("/proc/self/maps")
    if not maps_path.is_file():
        pytest.skip("needs /proc/self/maps")
    for line in maps_path.read_text().splitlines():
        if soname_substring in line and "/" in line:
            candidate = Path(line[line.index("/") :].strip())
            if candidate.is_file():
                return candidate
    pytest.skip(f"loaded {soname_substring} shared object not found")
    raise AssertionError("unreachable")  # pragma: no cover


def test_extract_from_file_detects_libxml2_five_digit_version(tmp_path: Path) -> None:
    xml_bin = tmp_path / "with_libxml2"
    xml_bin.write_bytes(b"xmlParserVersion\x00xmlCheckVersion\x0020914\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(xml_bin)
    ] == [("libxml2", "2.9.14", "embedded_string")]

    git_bin = tmp_path / "with_libxml2_git"
    git_bin.write_bytes(
        b"Fatal: program compiled against libxml\x00"
        b"http://www.w3.org/XML/1998/namespace\x0021207-GITv2.12.7\x00"
    )
    assert [(c["name"], c["version"]) for c in S.extract_components_from_file(git_bin)] == [
        ("libxml2", "2.12.7")
    ]

    split_xml = tmp_path / "libxml2_split"
    split_xml.write_bytes((b"A" * 60) + b"\x0020914\x00xmlParserVersion\x00xmlCheckVersion\x00")
    assert [
        (c["name"], c["version"])
        for c in S.extract_components_from_file(split_xml, chunk_bytes=64, overlap_bytes=32)
    ] == [("libxml2", "2.9.14")]

    unrelated = tmp_path / "unrelated_digits"
    unrelated.write_bytes(b"xmlParserVersion\x00\x0020914\x00")
    assert S.extract_components_from_file(unrelated) == []


def test_extract_from_file_detects_liblzma_standalone_version(tmp_path: Path) -> None:
    lzma_bin = tmp_path / "with_liblzma"
    lzma_bin.write_bytes(b"lzma_version_string\x00lzma_version_number\x005.4.5\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(lzma_bin)
    ] == [("xz", "5.4.5", "embedded_string")]

    split_lzma = tmp_path / "liblzma_split"
    split_lzma.write_bytes(
        (b"A" * 60) + b"\x005.4.5\x00lzma_version_string\x00lzma_version_number\x00"
    )
    assert [
        (c["name"], c["version"])
        for c in S.extract_components_from_file(split_lzma, chunk_bytes=64, overlap_bytes=32)
    ] == [("xz", "5.4.5")]

    consumer = tmp_path / "consumer_binary"
    consumer.write_bytes(b"liblzma.so.5\x00XZ_5.0\x00lzma_version_string\x005.4.5\x00")
    assert S.extract_components_from_file(consumer) == []


def test_extract_from_file_detects_zstd_and_zlib_standalone_versions(tmp_path: Path) -> None:
    zstd_bin = tmp_path / "with_zstd"
    zstd_bin.write_bytes(b"Destination buffer is too small\x00ZSTD_versionString\x001.5.7\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(zstd_bin)
    ] == [("zstd", "1.5.7", "embedded_string")]

    zlib_bin = tmp_path / "with_zlib"
    zlib_bin.write_bytes(b"invalid distance too far back\x00need dictionary\x001.2.11\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(zlib_bin)
    ] == [("zlib", "1.2.11", "embedded_string")]

    zlib_short = tmp_path / "with_zlib_short"
    zlib_short.write_bytes(b"incorrect header check\x00incorrect data check\x001.3\x00")
    assert [(c["name"], c["version"]) for c in S.extract_components_from_file(zlib_short)] == [
        ("zlib", "1.3")
    ]

    uncorroborated = tmp_path / "uncorroborated"
    uncorroborated.write_bytes(b"ZSTD_versionString\x001.5.7\x00need dictionary\x001.2.11\x00")
    assert S.extract_components_from_file(uncorroborated) == []


def test_extract_from_file_detects_real_libxml2_shared_library() -> None:
    lib_name = ctypes.util.find_library("xml2")
    if not lib_name:
        pytest.skip("needs Linux libxml2 shared object")
    lib = ctypes.CDLL(lib_name)
    raw_version = ctypes.c_char_p.in_dll(lib, "xmlParserVersion").value
    assert isinstance(raw_version, bytes)
    raw = raw_version.decode("ascii")
    expected_version = f"{int(raw[0:1])}.{int(raw[1:3])}.{int(raw[3:5])}"
    lib_path = _find_loaded_shared_object("libxml2.so")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "libxml2"] == [
        ("libxml2", expected_version, "embedded_string")
    ]
    assert [c for c in found if c["name"] == "xz"] == []


def test_extract_from_file_detects_real_liblzma_shared_library() -> None:
    lib_name = ctypes.util.find_library("lzma")
    if not lib_name:
        pytest.skip("needs Linux liblzma shared object")
    lib = ctypes.CDLL(lib_name)
    get_ver = getattr(lib, "lzma_version_string", None)
    if get_ver is None:
        pytest.skip("lzma_version_string symbol unavailable")
    get_ver.restype = ctypes.c_char_p
    raw_version = get_ver()
    assert isinstance(raw_version, bytes)
    expected_version = raw_version.decode("ascii")
    lib_path = _find_loaded_shared_object("liblzma.so")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "xz"] == [
        ("xz", expected_version, "embedded_string")
    ]


def test_extract_from_file_detects_real_libzstd_shared_library() -> None:
    lib_name = ctypes.util.find_library("zstd")
    if not lib_name:
        pytest.skip("needs Linux libzstd shared object")
    lib = ctypes.CDLL(lib_name)
    get_ver = getattr(lib, "ZSTD_versionString", None)
    if get_ver is None:
        pytest.skip("ZSTD_versionString symbol unavailable")
    get_ver.restype = ctypes.c_char_p
    raw_version = get_ver()
    assert isinstance(raw_version, bytes)
    expected_version = raw_version.decode("ascii")
    lib_path = _find_loaded_shared_object("libzstd.so")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "zstd"] == [
        ("zstd", expected_version, "embedded_string")
    ]


def test_extract_from_file_detects_real_zlib_shared_library() -> None:
    lib_name = ctypes.util.find_library("z")
    if not lib_name:
        pytest.skip("needs Linux zlib shared object")
    lib = ctypes.CDLL(lib_name)
    get_ver = getattr(lib, "zlibVersion", None)
    if get_ver is None:
        pytest.skip("zlibVersion symbol unavailable")
    get_ver.restype = ctypes.c_char_p
    raw_version = get_ver()
    assert isinstance(raw_version, bytes)
    expected_version = raw_version.decode("ascii")
    lib_path = _find_loaded_shared_object("libz.so")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "zlib"] == [
        ("zlib", expected_version, "embedded_string")
    ]


def test_max_scan_bytes_covers_upload_ceiling() -> None:
    assert S.MAX_SCAN_BYTES >= ARTIFACT_MAX_BYTES_CEILING


def test_extract_from_file_raises_when_scan_budget_exceeded(tmp_path: Path) -> None:
    target = tmp_path / "large"
    target.write_bytes(b"OpenSSL 1.0.2k\x00" + (b"A" * 85))
    assert len(target.read_bytes()) == 100

    assert [
        (c["name"], c["version"])
        for c in S.extract_components_from_file(target, max_scan_bytes=100)
    ] == [("openssl", "1.0.2k")]
    with pytest.raises(S.ScanLimitExceeded):
        S.extract_components_from_file(target, max_scan_bytes=64)


def test_extract_from_file_detects_pcre2_nghttp2_cares_and_curl_space_banner(
    tmp_path: Path,
) -> None:
    pcre2_bin = tmp_path / "with_pcre2"
    pcre2_bin.write_bytes(
        b"PCRE2 does not support\x00missing closing parenthesis\x0010.42 2022-12-11\x00"
    )
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(pcre2_bin)
    ] == [("pcre2", "10.42", "embedded_string")]

    pcre2_rc = tmp_path / "with_pcre2_rc"
    pcre2_rc.write_bytes(
        (b"A" * 58)
        + b"\x0010.44-RC1 2024-06-09\x00pcre2_config_8\x00unrecognized character after\x00"
    )
    assert [
        (c["name"], c["version"])
        for c in S.extract_components_from_file(pcre2_rc, chunk_bytes=64, overlap_bytes=40)
    ] == [("pcre2", "10.44-RC1")]

    nghttp2_bin = tmp_path / "with_nghttp2"
    nghttp2_bin.write_bytes(b"PRI * HTTP/2.0\x00nghttp2_version\x001.58.0\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(nghttp2_bin)
    ] == [("nghttp2", "1.58.0", "embedded_string")]

    cares_bin = tmp_path / "with_cares"
    cares_bin.write_bytes(b"Domain name not found\x00ares_version\x001.24.0\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(cares_bin)
    ] == [("c_ares", "1.24.0", "embedded_string")]

    curl_bin = tmp_path / "with_curl"
    curl_bin.write_bytes(b"CLIENT libcurl 7.81.0\x00")
    assert [
        (c["name"], c["version"], c["source"]) for c in S.extract_components_from_file(curl_bin)
    ] == [("curl", "7.81.0", "embedded_string")]

    consumer = tmp_path / "consumer"
    consumer.write_bytes(
        b"nghttp2_version\x001.58.0\x00ares_version\x001.24.0\x0010.42 2022-12-11\x00"
    )
    assert S.extract_components_from_file(consumer) == []


def test_extract_from_file_detects_real_libpcre2_shared_library() -> None:
    lib_name = ctypes.util.find_library("pcre2-8")
    if not lib_name:
        pytest.skip("needs Linux libpcre2-8 shared object")
    lib = ctypes.CDLL(lib_name)
    config_fn = getattr(lib, "pcre2_config_8", None)
    if config_fn is None:
        pytest.skip("pcre2_config_8 symbol unavailable")
    buf = ctypes.create_string_buffer(64)
    assert config_fn(ctypes.c_uint32(11), buf) > 0  # PCRE2_CONFIG_VERSION = 11
    expected_version = buf.value.decode("ascii").split()[0]
    lib_path = _find_loaded_shared_object("libpcre2-8.so")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "pcre2"] == [
        ("pcre2", expected_version, "embedded_string")
    ]


def test_extract_from_file_detects_real_libcurl_shared_library() -> None:
    lib_name = ctypes.util.find_library("curl")
    if not lib_name:
        pytest.skip("needs Linux libcurl shared object")
    lib = ctypes.CDLL(lib_name)
    get_ver = getattr(lib, "curl_version", None)
    if get_ver is None:
        pytest.skip("curl_version symbol unavailable")
    get_ver.restype = ctypes.c_char_p
    raw_version = get_ver()
    assert isinstance(raw_version, bytes)
    expected_version = raw_version.decode("ascii").split()[0].split("/")[1]
    lib_path = _find_loaded_shared_object("libcurl.so")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "curl"] == [
        ("curl", expected_version, "embedded_string")
    ]
    assert [c for c in found if c["name"] == "nghttp2"] == []


def test_extract_from_file_detects_real_libnghttp2_shared_library() -> None:
    lib_name = ctypes.util.find_library("nghttp2")
    if not lib_name:
        pytest.skip("needs Linux libnghttp2 shared object")
    lib = ctypes.CDLL(lib_name)
    get_ver = getattr(lib, "nghttp2_version", None)
    if get_ver is None:
        pytest.skip("nghttp2_version symbol unavailable")

    class _Nghttp2Info(ctypes.Structure):
        _fields_ = [
            ("age", ctypes.c_int),
            ("version_num", ctypes.c_int),
            ("version_str", ctypes.c_char_p),
        ]

    get_ver.restype = ctypes.POINTER(_Nghttp2Info)
    info = get_ver(ctypes.c_int(0)).contents
    assert isinstance(info.version_str, bytes)
    expected_version = info.version_str.decode("ascii")
    lib_path = _find_loaded_shared_object("libnghttp2.so")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "nghttp2"] == [
        ("nghttp2", expected_version, "embedded_string")
    ]


def test_extract_from_file_detects_real_libcares_shared_library() -> None:
    lib_name = ctypes.util.find_library("cares")
    if not lib_name:
        pytest.skip("needs Linux libcares shared object")
    lib = ctypes.CDLL(lib_name)
    get_ver = getattr(lib, "ares_version", None)
    if get_ver is None:
        pytest.skip("ares_version symbol unavailable")
    get_ver.restype = ctypes.c_char_p
    ver_num = ctypes.c_int()
    raw_version = get_ver(ctypes.byref(ver_num))
    assert isinstance(raw_version, bytes)
    expected_version = raw_version.decode("ascii")
    lib_path = _find_loaded_shared_object("libcares.so")

    found = S.extract_components_from_file(lib_path)

    assert [(c["name"], c["version"], c["source"]) for c in found if c["name"] == "c_ares"] == [
        ("c_ares", expected_version, "embedded_string")
    ]


def test_extract_components_from_frameworks_maps_known_and_custom_frameworks() -> None:
    frameworks = [
        {
            "name": "OpenSSL",
            "bundle_id": "org.openssl.OpenSSL",
            "short_version": "1.0.2k",
            "version": "102",
            "evidence": "Frameworks/OpenSSL.framework/Info.plist",
        },
        {
            "name": "MyCrypto",
            "bundle_id": "com.example.libwebp",
            "short_version": None,
            "version": "1.3.2",
            "evidence": "Frameworks/MyCrypto.framework/Info.plist",
        },
        {
            "name": "Alamofire",
            "bundle_id": "org.alamofire.Alamofire",
            "short_version": "5.9.1",
            "version": "1",
            "evidence": "Frameworks/Alamofire.framework/Info.plist",
        },
    ]

    found = S.extract_components_from_frameworks(frameworks)
    assert found == [
        {
            "name": "openssl",
            "display_name": "OpenSSL",
            "version": "1.0.2k",
            "source": "framework_plist",
            "evidence": "Frameworks/OpenSSL.framework/Info.plist",
        },
        {
            "name": "libwebp",
            "display_name": "libwebp",
            "version": "1.3.2",
            "source": "framework_plist",
            "evidence": "Frameworks/MyCrypto.framework/Info.plist",
        },
        {
            "name": "alamofire",
            "display_name": "Alamofire",
            "version": "5.9.1",
            "source": "framework_plist",
            "evidence": "Frameworks/Alamofire.framework/Info.plist",
        },
    ]

    merged = S.merge_components(
        [
            *found,
            {
                "name": "openssl",
                "display_name": "OpenSSL",
                "version": "1.0.2k",
                "source": "embedded_string",
                "evidence": "OpenSSL 1.0.2k",
            },
        ],
        [],
    )
    openssl = next(c for c in merged if c["name"] == "openssl")
    assert openssl["source"] == "framework_plist"
