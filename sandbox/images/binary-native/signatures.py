"""Signature-based third-party component extractor for native binaries (#104).

Standard-library only so it runs cleanly inside the isolated `binary-native` container.
Extracts components from:
1. Imported library names and full versioned SONAMEs identified by LIEF.
2. Curated embedded upstream version banners read in bounded, overlapping file chunks.
"""

import os
import re
import stat
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

CHUNK_BYTES: Final = 1024 * 1024
OVERLAP_BYTES: Final = 512
# Matches attacksurf.config.ARTIFACT_MAX_BYTES_CEILING (512 MiB).
MAX_SCAN_BYTES: Final = 512 * 1024 * 1024
MAX_COMPONENTS: Final = 100
MAX_VERSIONS_PER_COMPONENT: Final = 4
MAX_ANCHOR_EVALS_PER_SIG: Final = 2000
MAX_EVIDENCE_LEN: Final = 128


class ScanLimitExceeded(Exception):
    """Raised when an input binary exceeds the configured scan byte budget."""


_BOUNDARY = rb"(?=[\s\x00,;:/)\]'\"-]|$)"
_SOURCE_RANK: Final[dict[str, int]] = {
    "import": 0,
    "soname": 1,
    "embedded_string": 2,
    "framework_plist": 3,
}
_MAX_STANDALONE_CANDIDATES: Final = 8
_BZIP2_MARKERS: Final = (b"bzip2", b"BZ2_bzlibVersion", b"combined CRC =")
_BZIP2_DATE_ANCHORS: Final = (
    b"-Jan-",
    b"-Feb-",
    b"-Mar-",
    b"-Apr-",
    b"-May-",
    b"-Jun-",
    b"-Jul-",
    b"-Aug-",
    b"-Sep-",
    b"-Sept-",
    b"-Oct-",
    b"-Nov-",
    b"-Dec-",
)
_BZIP2_STANDALONE_RE: Final = re.compile(
    rb"(?:^|[\x00\s])(?P<version>1\.\d+\.\d+),\s+\d{1,2}-"
    rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sept?|Oct|Nov|Dec)-(?:199\d|20\d\d)" + _BOUNDARY
)
_BZIP2_LOOKBEHIND: Final = 16
_BZIP2_WINDOW: Final = 16


@dataclass(frozen=True)
class EmbeddedSignature:
    """Signature for an embedded upstream version banner inside a binary's byte stream."""

    name: str
    display_name: str
    anchors: tuple[bytes, ...]
    pattern: re.Pattern[bytes]
    lookbehind: int = 0
    window: int = 160


@dataclass(frozen=True)
class ImportSignature:
    """Signature for an imported shared library name / SONAME."""

    name: str
    display_name: str
    library_re: re.Pattern[str]
    soname_version_re: re.Pattern[str] | None = None


EMBEDDED_SIGNATURES: tuple[EmbeddedSignature, ...] = (
    EmbeddedSignature(
        name="openssl",
        display_name="OpenSSL",
        anchors=(b"OpenSSL ",),
        pattern=re.compile(
            rb"OpenSSL (?P<version>\d+\.\d+\.\d+[a-z]?(?:-(?:alpha|beta|pre|rc)\d*)?)"
            rb"(?:-fips)?" + _BOUNDARY
        ),
    ),
    EmbeddedSignature(
        name="zlib",
        display_name="zlib",
        anchors=(b"inflate ", b"deflate "),
        pattern=re.compile(
            rb"(?:inflate|deflate)\s+(?P<version>\d+\.\d+(?:\.\d+){0,2})\s+Copyright"
        ),
    ),
    EmbeddedSignature(
        name="curl",
        display_name="libcurl",
        anchors=(b"libcurl/", b"libcurl "),
        pattern=re.compile(rb"libcurl[/ ](?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="sqlite",
        display_name="SQLite",
        anchors=(b"SQLite",),
        pattern=re.compile(
            rb"SQLite(?:\s+version)?\s+(?P<version>3\.\d+\.\d+(?:\.\d+)?)" + _BOUNDARY
        ),
    ),
    EmbeddedSignature(
        name="libpng",
        display_name="libpng",
        anchors=(b"libpng version ",),
        pattern=re.compile(
            rb"libpng version\s+(?P<version>\d+\.\d+\.\d+(?:(?:alpha|beta|rc)\d*)?)" + _BOUNDARY
        ),
    ),
    EmbeddedSignature(
        name="busybox",
        display_name="BusyBox",
        anchors=(b"BusyBox v",),
        pattern=re.compile(rb"BusyBox\s+v(?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="libxml2",
        display_name="libxml2",
        anchors=(b"libxml2",),
        pattern=re.compile(rb"libxml2(?:\s+version:?\s*|/)(?P<version>2\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="expat",
        display_name="Expat",
        anchors=(b"expat_",),
        pattern=re.compile(rb"expat_(?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="libssh2",
        display_name="libssh2",
        anchors=(b"libssh2",),
        pattern=re.compile(rb"libssh2[/_ ](?P<version>1\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="libssh",
        display_name="libssh",
        anchors=(b"libssh-", b"libssh/", b"libssh_"),
        pattern=re.compile(rb"libssh[/_-](?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="bzip2",
        display_name="bzip2",
        anchors=(b"bzip2",),
        pattern=re.compile(
            rb"bzip2[^\x00]{0,60}?[Vv]ersion\s+(?P<version>1\.\d+\.\d+)" + _BOUNDARY
        ),
    ),
    EmbeddedSignature(
        name="xz",
        display_name="XZ Utils",
        anchors=(b"liblzma ", b"liblzma/", b"XZ Utils "),
        pattern=re.compile(rb"(?:liblzma|XZ Utils)[/\s]+(?P<version>5\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="zstd",
        display_name="Zstandard",
        anchors=(b"zstd ", b"Zstandard "),
        pattern=re.compile(rb"(?:zstd|Zstandard)\s+v?(?P<version>1\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="libjpeg_turbo",
        display_name="libjpeg-turbo",
        anchors=(b"libjpeg-turbo ",),
        pattern=re.compile(rb"libjpeg-turbo\s+version\s+(?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="libtiff",
        display_name="libtiff",
        anchors=(b"LIBTIFF,",),
        pattern=re.compile(rb"LIBTIFF,\s*Version\s+(?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="pcre2",
        display_name="PCRE2",
        anchors=(b"PCRE2 ",),
        pattern=re.compile(rb"PCRE2\s+(?P<version>10\.\d+(?:\.\d+)?)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="nghttp2",
        display_name="nghttp2",
        anchors=(b"nghttp2/",),
        pattern=re.compile(rb"nghttp2/(?P<version>1\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="mbedtls",
        display_name="Mbed TLS",
        anchors=(b"mbed TLS ", b"Mbed TLS ", b"mbedtls "),
        pattern=re.compile(rb"(?:[Mm]bed\s*TLS|mbedtls)\s+(?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="wolfssl",
        display_name="wolfSSL",
        anchors=(b"wolfSSL ", b"wolfSSL/"),
        pattern=re.compile(rb"wolfSSL[/\s]+(?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="freetype",
        display_name="FreeType",
        anchors=(b"FreeType ",),
        pattern=re.compile(rb"FreeType\s+(?P<version>2\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="lua",
        display_name="Lua",
        anchors=(b"Lua 5.",),
        pattern=re.compile(rb"Lua\s+(?P<version>5\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="libarchive",
        display_name="libarchive",
        anchors=(b"libarchive ",),
        pattern=re.compile(rb"libarchive\s+(?P<version>3\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="gnutls",
        display_name="GnuTLS",
        anchors=(b"GnuTLS ",),
        pattern=re.compile(rb"GnuTLS\s+(?P<version>3\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="c_ares",
        display_name="c-ares",
        anchors=(b"c-ares ", b"c-ares/"),
        pattern=re.compile(rb"c-ares[/\s]+(?P<version>1\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="libwebp",
        display_name="libwebp",
        anchors=(b"libwebp ", b"libwebp/", b"webp/"),
        pattern=re.compile(rb"(?:libwebp|webp)[/\s]+(?P<version>\d+\.\d+\.\d+)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="dropbear",
        display_name="Dropbear SSH",
        anchors=(b"Dropbear", b"dropbear_"),
        pattern=re.compile(
            rb"(?:Dropbear[^\x00]{0,32}?v|dropbear_)(?P<version>20\d{2}\.\d+)" + _BOUNDARY
        ),
    ),
    EmbeddedSignature(
        name="openssh",
        display_name="OpenSSH",
        anchors=(b"OpenSSH_",),
        pattern=re.compile(rb"OpenSSH_(?P<version>\d+\.\d+(?:p\d+)?)" + _BOUNDARY),
    ),
    EmbeddedSignature(
        name="glibc",
        display_name="GNU C Library",
        anchors=(b"GNU C Library",),
        pattern=re.compile(
            rb"GNU C Library[^\x00]{0,96}?version\s+(?P<version>2\.\d+(?:\.\d+)?)"
            rb"(?=\.?(?:[\s\x00,;:/)\]'\"-]|$))"
        ),
    ),
    EmbeddedSignature(
        name="musl",
        display_name="musl",
        anchors=(b"musl libc",),
        pattern=re.compile(
            rb"musl libc[^\x00]{0,48}?Version\s+(?P<version>1\.\d+\.\d+)" + _BOUNDARY
        ),
    ),
)

IMPORT_SIGNATURES: tuple[ImportSignature, ...] = (
    ImportSignature(
        name="openssl",
        display_name="OpenSSL",
        library_re=re.compile(r"^(?:lib)?(?:ssl|crypto)(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="zlib",
        display_name="zlib",
        library_re=re.compile(r"^(?:libz|zlib1?)(?:\.(?:so|dylib|dll)|\.|$)"),
        soname_version_re=re.compile(r"^libz\.so\.(\d+\.\d+\.\d+)$"),
    ),
    ImportSignature(
        name="curl",
        display_name="libcurl",
        library_re=re.compile(r"^libcurl(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="sqlite",
        display_name="SQLite",
        library_re=re.compile(r"^(?:lib)?sqlite3(?:[-.]|\.(?:so|dylib|dll)|$)"),
        soname_version_re=re.compile(r"^libsqlite3\.so\.(3\.\d+\.\d+)$"),
    ),
    ImportSignature(
        name="libpng",
        display_name="libpng",
        library_re=re.compile(r"^libpng\d*(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="libxml2",
        display_name="libxml2",
        library_re=re.compile(r"^libxml2(?:[-.]|\.(?:so|dylib|dll)|$)"),
        soname_version_re=re.compile(r"^libxml2\.so\.(2\.\d+\.\d+)$"),
    ),
    ImportSignature(
        name="expat",
        display_name="Expat",
        library_re=re.compile(r"^libexpat(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="libssh2",
        display_name="libssh2",
        library_re=re.compile(r"^libssh2(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="libssh",
        display_name="libssh",
        library_re=re.compile(r"^libssh(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="bzip2",
        display_name="bzip2",
        library_re=re.compile(r"^libbz2(?:[-.]|\.(?:so|dylib|dll)|$)"),
        soname_version_re=re.compile(r"^libbz2\.so\.(1\.0\.\d+)$"),
    ),
    ImportSignature(
        name="xz",
        display_name="XZ Utils",
        library_re=re.compile(r"^liblzma(?:[-.]|\.(?:so|dylib|dll)|$)"),
        soname_version_re=re.compile(r"^liblzma\.so\.(5\.\d+\.\d+)$"),
    ),
    ImportSignature(
        name="zstd",
        display_name="Zstandard",
        library_re=re.compile(r"^libzstd(?:[-.]|\.(?:so|dylib|dll)|$)"),
        soname_version_re=re.compile(r"^libzstd\.so\.(1\.\d+\.\d+)$"),
    ),
    ImportSignature(
        name="libjpeg_turbo",
        display_name="libjpeg-turbo",
        library_re=re.compile(r"^lib(?:jpeg|turbojpeg)(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="libtiff",
        display_name="libtiff",
        library_re=re.compile(r"^libtiff(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="pcre2",
        display_name="PCRE2",
        library_re=re.compile(r"^libpcre2(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="nghttp2",
        display_name="nghttp2",
        library_re=re.compile(r"^libnghttp2(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="mbedtls",
        display_name="Mbed TLS",
        library_re=re.compile(r"^libmbed(?:tls|crypto|x509)(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="wolfssl",
        display_name="wolfSSL",
        library_re=re.compile(r"^libwolfssl(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="freetype",
        display_name="FreeType",
        library_re=re.compile(r"^(?:lib)?freetype\d*(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="lua",
        display_name="Lua",
        library_re=re.compile(r"^liblua[\d.]*(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="libarchive",
        display_name="libarchive",
        library_re=re.compile(r"^libarchive(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="gnutls",
        display_name="GnuTLS",
        library_re=re.compile(r"^libgnutls(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="c_ares",
        display_name="c-ares",
        library_re=re.compile(r"^libcares(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="libwebp",
        display_name="libwebp",
        library_re=re.compile(r"^libwebp(?:[-.]|\.(?:so|dylib|dll)|$)"),
    ),
    ImportSignature(
        name="glibc",
        display_name="GNU C Library",
        library_re=re.compile(r"^libc\.so\.\d+"),
    ),
    ImportSignature(
        name="musl",
        display_name="musl",
        library_re=re.compile(r"^ld-musl-|^libc\.musl-"),
    ),
)


def _open_no_follow(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def _clean_text(value: str, limit: int = MAX_EVIDENCE_LEN) -> str:
    cleaned = "".join(ch for ch in value if ch.isprintable())
    return cleaned[:limit]


@dataclass(frozen=True)
class _BufferWindow:
    buf: bytes
    prev_tail_len: int
    overlap_bytes: int
    is_last: bool


def _scan_signature_in_buffer(
    window: _BufferWindow,
    sig: EmbeddedSignature,
    versions: set[str],
    results: list[dict[str, str | None]],
    evals: int,
) -> int:
    guard = min(sig.window, max(0, window.overlap_bytes - sig.lookbehind))
    start_pos = max(0, window.prev_tail_len - guard)
    stop_pos = len(window.buf) if window.is_last else max(0, len(window.buf) - guard)
    for anchor in sig.anchors:
        pos = start_pos
        while evals < MAX_ANCHOR_EVALS_PER_SIG and len(versions) < MAX_VERSIONS_PER_COMPONENT:
            idx = window.buf.find(anchor, pos)
            if idx < 0 or idx >= stop_pos:
                break
            evals += 1
            start = max(0, idx - sig.lookbehind)
            end = min(len(window.buf), idx + sig.window)
            match = sig.pattern.search(window.buf[start:end])
            if match is not None:
                version = _clean_text(match.group("version").decode("ascii", errors="ignore"), 64)
                if version and version not in versions:
                    versions.add(version)
                    evidence = _clean_text(match.group(0).decode("utf-8", errors="replace"))
                    results.append(
                        {
                            "name": sig.name,
                            "display_name": sig.display_name,
                            "version": version,
                            "source": "embedded_string",
                            "evidence": evidence,
                        }
                    )
            pos = idx + len(anchor)
    return evals


def _format_libxml2_version(raw: str) -> str:
    return f"{int(raw[0:1])}.{int(raw[1:3])}.{int(raw[3:5])}"


@dataclass(frozen=True)
class _NulVersionRule:
    name: str
    display_name: str
    primary_markers: tuple[bytes, ...]
    secondary_markers: tuple[bytes, ...]
    anchors: tuple[bytes, ...]
    pattern: re.Pattern[bytes]
    window: int
    evidence_prefix: str
    format_version: Callable[[str], str] | None = None
    exclude_other_versions: bool = True


_NUL_VERSION_RULES: Final[tuple[_NulVersionRule, ...]] = (
    _NulVersionRule(
        name="sqlite",
        display_name="SQLite",
        primary_markers=(b"SQLite format 3",),
        secondary_markers=(b"sqlite_master", b"sqlite_schema", b"etilqs_"),
        anchors=(b"\x003.",),
        pattern=re.compile(rb"\x00(?P<version>3\.\d{1,3}\.\d{1,3})(?=\x00)"),
        window=16,
        evidence_prefix="SQLite format 3 / ",
    ),
    _NulVersionRule(
        name="libxml2",
        display_name="libxml2",
        primary_markers=(
            b"Fatal: program compiled against libxml",
            b"xmlParserVersion",
            b"__xmlParserVersion",
        ),
        secondary_markers=(b"http://www.w3.org/XML/1998/namespace", b"xmlCheckVersion"),
        anchors=(b"\x0020", b"\x0021"),
        pattern=re.compile(rb"\x00(?P<version>2[01]\d{3})(?=[\x00-])"),
        window=16,
        evidence_prefix="xmlParserVersion / ",
        format_version=_format_libxml2_version,
        exclude_other_versions=False,
    ),
    _NulVersionRule(
        name="xz",
        display_name="XZ Utils",
        primary_markers=(b"lzma_version_string",),
        secondary_markers=(
            b"lzma_version_number",
            b"lzma_stream_flags_compare",
            b"lzma_index_stream_flags",
            b"lzma_filter_encoder_is_supported",
        ),
        anchors=(b"\x005.",),
        pattern=re.compile(rb"\x00(?P<version>5\.\d{1,3}\.\d{1,3})(?=\x00)"),
        window=16,
        evidence_prefix="lzma_version_string / ",
    ),
    _NulVersionRule(
        name="zstd",
        display_name="Zstandard",
        primary_markers=(b"Destination buffer is too small", b"Unsupported frame parameter"),
        secondary_markers=(b"Dictionary is corrupted", b"ZSTD_versionString"),
        anchors=(b"\x001.",),
        pattern=re.compile(rb"\x00(?P<version>1\.\d{1,3}\.\d{1,3})(?=\x00)"),
        window=16,
        evidence_prefix="ZSTD_versionString / ",
    ),
    _NulVersionRule(
        name="zlib",
        display_name="zlib",
        primary_markers=(b"invalid distance too far back", b"incorrect header check"),
        secondary_markers=(b"need dictionary", b"incorrect data check"),
        anchors=(b"\x001.",),
        pattern=re.compile(rb"\x00(?P<version>1\.\d{1,3}(?:\.\d{1,3})?)(?=\x00)"),
        window=16,
        evidence_prefix="zlib / ",
    ),
    _NulVersionRule(
        name="pcre2",
        display_name="PCRE2",
        primary_markers=(
            b"PCRE2 does not support",
            b"pcre2_config_8",
            b"pcre2_config_16",
            b"pcre2_config_32",
        ),
        secondary_markers=(b"missing closing parenthesis", b"unrecognized character after"),
        anchors=(b"\x0010.",),
        pattern=re.compile(
            rb"\x00(?P<version>10\.\d{1,2}(?:-(?:RC|DEV)\d*)?)\s+(?:20\d{2}-\d{2}-\d{2})(?=\x00)"
        ),
        window=32,
        evidence_prefix="pcre2 / ",
        exclude_other_versions=False,
    ),
    _NulVersionRule(
        name="nghttp2",
        display_name="nghttp2",
        primary_markers=(b"PRI * HTTP/2.0",),
        secondary_markers=(b"nghttp2_version", b"nghttp2_strerror"),
        anchors=(b"\x001.",),
        pattern=re.compile(rb"\x00(?P<version>1\.\d{1,3}\.\d{1,3})(?=\x00)"),
        window=16,
        evidence_prefix="nghttp2_version / ",
    ),
    _NulVersionRule(
        name="c_ares",
        display_name="c-ares",
        primary_markers=(b"Domain name not found",),
        secondary_markers=(b"ares_version", b"ares_strerror", b"ares_library_init"),
        anchors=(b"\x001.",),
        pattern=re.compile(rb"\x00(?P<version>1\.\d{1,3}\.\d{1,3})(?=\x00)"),
        window=16,
        evidence_prefix="ares_version / ",
    ),
)


@dataclass
class _NulRuleState:
    rule: _NulVersionRule
    has_primary: bool = False
    has_secondary: bool = False
    candidates: set[str] = field(default_factory=set)
    evals: int = 0


def _scan_nul_rule(window: _BufferWindow, state: _NulRuleState) -> None:
    guard = min(state.rule.window, max(0, window.overlap_bytes))
    start_pos = max(0, window.prev_tail_len - guard)
    stop_pos = len(window.buf) if window.is_last else max(0, len(window.buf) - guard)
    for anchor in state.rule.anchors:
        pos = start_pos
        while (
            state.evals < MAX_ANCHOR_EVALS_PER_SIG
            and len(state.candidates) <= _MAX_STANDALONE_CANDIDATES
        ):
            idx = window.buf.find(anchor, pos)
            if idx < 0 or idx >= stop_pos:
                break
            state.evals += 1
            match = state.rule.pattern.match(window.buf[idx : idx + state.rule.window])
            if match is not None:
                version = _clean_text(match.group("version").decode("ascii", errors="ignore"), 64)
                if version and state.rule.format_version is not None:
                    version = state.rule.format_version(version)
                if version:
                    state.candidates.add(version)
            pos = idx + len(anchor)


def _maybe_append_nul_fallback(
    state: _NulRuleState,
    seen_versions: dict[str, set[str]],
    results: list[dict[str, str | None]],
) -> None:
    rule = state.rule
    if seen_versions.get(rule.name) or not (state.has_primary and state.has_secondary):
        return
    if (
        state.evals >= MAX_ANCHOR_EVALS_PER_SIG
        or len(state.candidates) > _MAX_STANDALONE_CANDIDATES
    ):
        return
    remaining = set(state.candidates)
    if rule.exclude_other_versions:
        other_versions = {
            version
            for name, versions in seen_versions.items()
            if name != rule.name
            for version in versions
        }
        remaining -= other_versions
    if len(remaining) != 1:
        return
    version = next(iter(remaining))
    seen_versions[rule.name].add(version)
    results.append(
        {
            "name": rule.name,
            "display_name": rule.display_name,
            "version": version,
            "source": "embedded_string",
            "evidence": _clean_text(f"{rule.evidence_prefix}{version}"),
        }
    )


def _scan_bzip2_standalone(
    window: _BufferWindow,
    candidates: dict[str, str],
    evals: int,
) -> int:
    guard = min(_BZIP2_WINDOW, max(0, window.overlap_bytes - _BZIP2_LOOKBEHIND))
    start_pos = max(0, window.prev_tail_len - guard)
    stop_pos = len(window.buf) if window.is_last else max(0, len(window.buf) - guard)
    for anchor in _BZIP2_DATE_ANCHORS:
        pos = start_pos
        while evals < MAX_ANCHOR_EVALS_PER_SIG and len(candidates) < MAX_VERSIONS_PER_COMPONENT:
            idx = window.buf.find(anchor, pos)
            if idx < 0 or idx >= stop_pos:
                break
            evals += 1
            start = max(0, idx - _BZIP2_LOOKBEHIND)
            end = min(len(window.buf), idx + _BZIP2_WINDOW)
            match = _BZIP2_STANDALONE_RE.search(window.buf[start:end])
            if match is not None:
                version = _clean_text(match.group("version").decode("ascii", errors="ignore"), 64)
                if version and version not in candidates:
                    raw_ev = match.group(0).lstrip(b"\x00 \t\r\n").decode("utf-8", errors="replace")
                    candidates[version] = _clean_text(raw_ev)
            pos = idx + len(anchor)
    return evals


@dataclass
class _FallbackState:
    nul_states: list[_NulRuleState]
    track_bzip2: bool
    has_bzip2_marker: bool = False
    bzip2_candidates: dict[str, str] = field(default_factory=dict)
    bzip2_evals: int = 0

    def observe(self, window: _BufferWindow, seen_versions: dict[str, set[str]]) -> None:
        for state in self.nul_states:
            if not seen_versions[state.rule.name]:
                state.has_primary = state.has_primary or any(
                    marker in window.buf for marker in state.rule.primary_markers
                )
                state.has_secondary = state.has_secondary or any(
                    marker in window.buf for marker in state.rule.secondary_markers
                )
                _scan_nul_rule(window, state)
        if self.track_bzip2 and not seen_versions["bzip2"]:
            self.has_bzip2_marker = self.has_bzip2_marker or any(
                marker in window.buf for marker in _BZIP2_MARKERS
            )
            self.bzip2_evals = _scan_bzip2_standalone(
                window, self.bzip2_candidates, self.bzip2_evals
            )

    def finalize(
        self, seen_versions: dict[str, set[str]], results: list[dict[str, str | None]]
    ) -> None:
        for state in self.nul_states:
            _maybe_append_nul_fallback(state, seen_versions, results)
        if self.track_bzip2 and not seen_versions.get("bzip2") and self.has_bzip2_marker:
            for version, evidence in sorted(self.bzip2_candidates.items()):
                results.append(
                    {
                        "name": "bzip2",
                        "display_name": "bzip2",
                        "version": version,
                        "source": "embedded_string",
                        "evidence": evidence,
                    }
                )


def extract_components_from_file(
    path: Path,
    *,
    signatures: Sequence[EmbeddedSignature] = EMBEDDED_SIGNATURES,
    chunk_bytes: int = CHUNK_BYTES,
    overlap_bytes: int = OVERLAP_BYTES,
    max_scan_bytes: int = MAX_SCAN_BYTES,
) -> list[dict[str, str | None]]:
    """Stream `path` in bounded overlapping chunks and match embedded component banners."""
    results: list[dict[str, str | None]] = []
    seen_versions: dict[str, set[str]] = {sig.name: set() for sig in signatures}
    eval_counts: dict[str, int] = {sig.name: 0 for sig in signatures}
    fallbacks = _FallbackState(
        nul_states=[_NulRuleState(rule=r) for r in _NUL_VERSION_RULES if r.name in seen_versions],
        track_bzip2="bzip2" in seen_versions,
    )

    with open(path, "rb", opener=_open_no_follow) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        if info.st_size > max_scan_bytes:
            raise ScanLimitExceeded(f"file exceeds scan budget ({max_scan_bytes} bytes)")
        tail = b""
        remaining = max_scan_bytes
        chunk = source.read(min(chunk_bytes, remaining)) if remaining > 0 else b""
        remaining -= len(chunk)
        while chunk:
            next_chunk = source.read(min(chunk_bytes, remaining)) if remaining > 0 else b""
            remaining -= len(next_chunk)
            window = _BufferWindow(
                buf=tail + chunk,
                prev_tail_len=len(tail),
                overlap_bytes=overlap_bytes,
                is_last=not next_chunk,
            )
            for sig in signatures:
                versions = seen_versions[sig.name]
                if len(versions) >= MAX_VERSIONS_PER_COMPONENT:
                    continue
                eval_counts[sig.name] = _scan_signature_in_buffer(
                    window, sig, versions, results, eval_counts[sig.name]
                )
            fallbacks.observe(window, seen_versions)
            tail = window.buf[-overlap_bytes:] if len(window.buf) > overlap_bytes else window.buf
            chunk = next_chunk
        if remaining == 0 and source.read(1):
            raise ScanLimitExceeded(f"file exceeds scan budget ({max_scan_bytes} bytes)")

    fallbacks.finalize(seen_versions, results)
    return results


def _basename(entry: str) -> str:
    return entry.replace("\\", "/").rsplit("/", 1)[-1].lower()


def extract_components_from_libraries(
    slices: Iterable[tuple[str | None, Sequence[str]]],
    *,
    signatures: Sequence[ImportSignature] = IMPORT_SIGNATURES,
) -> list[dict[str, str | None]]:
    """Map slice `soname` and imported `libraries` to normalized component records."""
    results: list[dict[str, str | None]] = []
    for soname, libs in slices:
        entries: list[tuple[bool, str]] = []
        if soname:
            entries.append((True, soname))
        for lib in libs:
            if lib:
                entries.append((False, lib))
        for is_soname, raw in entries:
            base = _basename(raw)
            if not base:
                continue
            for sig in signatures:
                if sig.library_re.match(base) is None:
                    continue
                version: str | None = None
                if sig.soname_version_re is not None:
                    ver_match = sig.soname_version_re.match(base)
                    if ver_match is not None:
                        version = _clean_text(ver_match.group(1), 64) or None
                prefix = "soname:" if (is_soname or version is not None) else "import:"
                source = "soname" if version is not None else "import"
                results.append(
                    {
                        "name": sig.name,
                        "display_name": sig.display_name,
                        "version": version,
                        "source": source,
                        "evidence": _clean_text(f"{prefix}{raw}"),
                    }
                )
                break
    return results


# Known native C library framework names / bundle-ID suffixes mapped to canonical component slugs
# matching `attacksurf.scanners.binary.components.BINARY_COMPONENT_CPES`.
_FRAMEWORK_ALIASES: Final[tuple[tuple[re.Pattern[str], str, str], ...]] = (
    (re.compile(r"^(?:openssl|libssl|libcrypto)$"), "openssl", "OpenSSL"),
    (re.compile(r"^(?:zlib|libz)$"), "zlib", "zlib"),
    (re.compile(r"^(?:curl|libcurl)$"), "curl", "libcurl"),
    (re.compile(r"^(?:sqlite|sqlite3|libsqlite3)$"), "sqlite", "SQLite"),
    (re.compile(r"^(?:libpng|png)$"), "libpng", "libpng"),
    (re.compile(r"^(?:libxml2|xml2)$"), "libxml2", "libxml2"),
    (re.compile(r"^(?:expat|libexpat)$"), "expat", "Expat"),
    (re.compile(r"^(?:libssh2|ssh2)$"), "libssh2", "libssh2"),
    (re.compile(r"^(?:libssh|ssh)$"), "libssh", "libssh"),
    (re.compile(r"^(?:bzip2|libbz2|bz2)$"), "bzip2", "bzip2"),
    (re.compile(r"^(?:xz|liblzma|lzma)$"), "xz", "XZ Utils"),
    (re.compile(r"^(?:zstd|zstandard|libzstd)$"), "zstd", "Zstandard"),
    (re.compile(r"^(?:libjpeg[-_]?turbo|turbojpeg|jpeg)$"), "libjpeg_turbo", "libjpeg-turbo"),
    (re.compile(r"^(?:libtiff|tiff)$"), "libtiff", "libtiff"),
    (re.compile(r"^(?:pcre2|libpcre2)$"), "pcre2", "PCRE2"),
    (re.compile(r"^(?:nghttp2|libnghttp2)$"), "nghttp2", "nghttp2"),
    (re.compile(r"^(?:mbedtls|mbed[-_]?tls|libmbedtls)$"), "mbedtls", "Mbed TLS"),
    (re.compile(r"^(?:wolfssl|libwolfssl)$"), "wolfssl", "wolfSSL"),
    (re.compile(r"^(?:freetype|freetype2|libfreetype)$"), "freetype", "FreeType"),
    (re.compile(r"^(?:lua|liblua)$"), "lua", "Lua"),
    (re.compile(r"^(?:libarchive|archive)$"), "libarchive", "libarchive"),
    (re.compile(r"^(?:gnutls|libgnutls)$"), "gnutls", "GnuTLS"),
    (re.compile(r"^(?:c[-_]?ares|libcares)$"), "c_ares", "c-ares"),
    (re.compile(r"^(?:libwebp|webp)$"), "libwebp", "libwebp"),
)


def _slugify_framework(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    return (slug[:64] or "framework").strip("_") or "framework"


def extract_components_from_frameworks(
    frameworks: Iterable[dict[str, str | None]],
) -> list[dict[str, str | None]]:
    """Map iOS `Frameworks/<Name>.framework/Info.plist` metadata to component records."""
    results: list[dict[str, str | None]] = []
    for fw in frameworks:
        raw_name = (fw.get("name") or "").strip()
        if not raw_name:
            continue
        bundle_id = (fw.get("bundle_id") or "").strip()
        version_raw = fw.get("short_version") or fw.get("version")
        version = _clean_text(version_raw, 64).strip() or None if version_raw else None
        evidence_path = _clean_text(
            fw.get("evidence") or f"Frameworks/{raw_name}.framework/Info.plist"
        )

        candidates = [raw_name.lower()]
        if bundle_id:
            candidates.append(bundle_id.rsplit(".", 1)[-1].lower())

        canonical_slug: str | None = None
        display_name = _clean_text(raw_name, 64).strip()
        evidence_path = evidence_path.strip()
        if not display_name or not evidence_path:
            continue
        for cand in candidates:
            for pattern, slug, pretty in _FRAMEWORK_ALIASES:
                if pattern.fullmatch(cand):
                    canonical_slug = slug
                    display_name = pretty
                    break
            if canonical_slug is not None:
                break

        results.append(
            {
                "name": canonical_slug or _slugify_framework(raw_name),
                "display_name": display_name,
                "version": version,
                "source": "framework_plist",
                "evidence": evidence_path,
            }
        )
    return results


def merge_components(
    embedded: Sequence[dict[str, str | None]],
    imported: Sequence[dict[str, str | None]],
    *,
    max_components: int = MAX_COMPONENTS,
    max_versions_per_component: int = MAX_VERSIONS_PER_COMPONENT,
) -> list[dict[str, str | None]]:
    """Deduplicate component detections, prefer versioned/higher-confidence sources, and cap."""
    best: dict[tuple[str, str | None], dict[str, str | None]] = {}
    for entry in (*embedded, *imported):
        name = entry.get("name")
        if not name:
            continue
        key = (name, entry.get("version"))
        existing = best.get(key)
        if (
            existing is None
            or _SOURCE_RANK[str(entry.get("source"))] > _SOURCE_RANK[str(existing.get("source"))]
        ):
            best[key] = dict(entry)

    versioned_names = {name for name, version in best if version is not None}
    filtered = [
        entry
        for (name, version), entry in best.items()
        if version is not None or name not in versioned_names
    ]

    # Enforce per-component version cap (prefer highest-ranked source, then sorted version).
    per_name_counts: dict[str, int] = {}
    capped_per_name: list[dict[str, str | None]] = []
    for entry in sorted(
        filtered,
        key=lambda item: (
            str(item["name"]),
            item["version"] is None,
            -_SOURCE_RANK[str(item["source"])],
            str(item.get("version") or ""),
        ),
    ):
        name = str(entry["name"])
        count = per_name_counts.get(name, 0)
        if count >= max_versions_per_component:
            continue
        per_name_counts[name] = count + 1
        capped_per_name.append(entry)

    # Prefer versioned detections over unversioned imports if total components exceed cap,
    # then sort deterministically for stable output and clean rescan diffs.
    capped_total = sorted(
        capped_per_name,
        key=lambda item: (
            item["version"] is None,
            -_SOURCE_RANK[str(item["source"])],
            str(item["name"]),
            str(item.get("version") or ""),
        ),
    )[:max_components]
    return sorted(
        capped_total,
        key=lambda item: (str(item["name"]), str(item.get("version") or ""), str(item["source"])),
    )
