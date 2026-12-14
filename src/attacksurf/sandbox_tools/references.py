"""Bounded static endpoint extraction; runs only on the sandbox's extracted files."""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

MAX_REFERENCES = 100
_MAX_HOST_LENGTH = 253
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_EXCLUDED_BINARY_HOSTS = frozenset(
    {
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "ns.adobe.com",
        "schemas.xmlsoap.org",
        "schemas.microsoft.com",
        "schemas.openxmlformats.org",
        "xml.org",
        "xmlpull.org",
        "purl.org",
        "example.com",
        "example.org",
        "example.net",
    }
)
_EXCLUDED_BINARY_TLDS = (".example", ".invalid", ".test")
_BINARY_NOISE_EXTENSIONS = frozenset(
    {
        "a",
        "apk",
        "asm",
        "bak",
        "bin",
        "c",
        "cc",
        "cfg",
        "class",
        "cpp",
        "css",
        "dat",
        "db",
        "dex",
        "dll",
        "dylib",
        "exe",
        "framework",
        "gif",
        "go",
        "h",
        "hh",
        "hpp",
        "html",
        "ini",
        "ipa",
        "java",
        "jpg",
        "js",
        "json",
        "kt",
        "log",
        "md",
        "nib",
        "o",
        "otf",
        "pdf",
        "plist",
        "png",
        "py",
        "rb",
        "rs",
        "sh",
        "so",
        "sqlite",
        "storyboard",
        "strings",
        "svg",
        "swift",
        "tmp",
        "ts",
        "ttf",
        "txt",
        "xml",
        "zip",
    }
)
_REVERSE_DNS_PREFIXES = (
    "com.",
    "org.",
    "net.",
    "io.",
    "java.",
    "javax.",
    "android.",
    "androidx.",
    "kotlin.",
    "apple.",
)
_STANDALONE_HOST_PORT_RE = re.compile(
    r"^(?:"
    r"\[(?P<ipv6>[a-f0-9:.]+)\](?::(?P<ipv6_port>[1-9][0-9]{0,4}))?"
    r"|(?P<bare_ipv6>[a-f0-9]{0,4}:[a-f0-9:.]*:[a-f0-9:.]*)"
    r"|(?P<host>[a-z0-9.-]+)(?::(?P<port>[1-9][0-9]{0,4}))?"
    r")$",
    re.IGNORECASE,
)
_MAX_PORT = 65535
_MIN_REVERSE_DNS_LABELS = 3
_MIN_TLD_LENGTH = 2
_SKIP_DIR = re.compile(
    r"\.git|tests?|__tests__|specs?|fixtures?|mocks|__mocks__|testdata|test_data|"
    r"docs?|documentation|examples?|node_modules|vendor"
)
_SKIP_NAMES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "go.sum", "bun.lockb"})
_CONFIG_EXT = re.compile(
    r"\.(?:cfg|cnf|conf|config|env|hcl|ini|json|properties|tf|tfvars|toml|xml|ya?ml)"
)
_CODE_EXT = re.compile(r"\.(?:c|cpp|cs|go|h|java|jsx?|kt|mjs|php|py|rb|rs|sh|sql|swift|tsx?|vue)")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DNS = re.compile(rf"{_LABEL}(?:\.{_LABEL})*", re.ASCII)
_BUCKET = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,220}[a-z0-9])?", re.ASCII)
_TOKEN = re.compile(
    r"(?<![\w./@%+*-])(?:"
    r"(?P<url>[a-z][a-z0-9+.-]{0,24}://[^\s\"'`<>\\]+)"
    r"|(?<!:)(?P<ipv6>\[[a-f0-9:.]{2,45}\]|(?=[a-f0-9]{0,4}:[a-f0-9:.]{0,42}:)[a-f0-9:.]{2,45})(?![:.])"
    r"|(?P<dotted>[a-z0-9-]+(?:\.[a-z0-9-]+)+\.?)"
    r")(?![\w.@%+*-])",
    re.IGNORECASE,
)
_CONFIG_HOST = re.compile(
    rf"^[ \t]*(?:export[ \t]+)?[\"']?(?:[\w.-]*[_.-])?(?:host|hostname|server)[\"']?"
    rf"[ \t]*[:=][ \t]*[\"']?(?P<host>{_LABEL})[\"']?[ \t]*(?:[,;]|#.*)?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass(frozen=True)
class Candidate:
    host: str
    scheme: str | None = None
    port: int | None = None
    in_config: bool = False


def _file_kind(path: Path) -> str | None:
    name, ext = path.name.lower(), path.suffix.lower()
    if (
        any(_SKIP_DIR.fullmatch(part.lower()) for part in path.parts[:-1])
        or name in _SKIP_NAMES
        or name.startswith(("example.", "readme", "changelog", "test_"))
        or name.endswith((".lock", ".example", ".sample"))
        or any(marker in name for marker in (".test.", ".spec.", "_test."))
    ):
        return None
    if _CONFIG_EXT.fullmatch(ext) or name == ".env" or name.startswith((".env.", "dockerfile")):
        return "config"
    return "code" if _CODE_EXT.fullmatch(ext) else None


def _host(value: str) -> str | None:
    host = value.lower().removesuffix(".")
    if len(host) > _MAX_HOST_LENGTH or "%" in host:
        return None
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host if _DNS.fullmatch(host) and not host.rsplit(".", 1)[-1].isdigit() else None


def _from_url(token: str, in_config: bool) -> Candidate | None:
    try:
        parsed = urlsplit(token)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if hostname is None or port == 0:
        return None
    if parsed.scheme in {"s3", "gs", "az"}:
        if _BUCKET.fullmatch(hostname):
            return Candidate(hostname, parsed.scheme, in_config=in_config)
        return None
    host = _host(hostname)
    if host is None:
        return None
    scheme = parsed.scheme if parsed.scheme in {"http", "https"} else None
    if scheme is None or (scheme, port) in {("http", 80), ("https", 443)}:
        port = None
    return Candidate(host, scheme, port, in_config)


def _candidates(text: str, *, in_config: bool) -> Iterable[Candidate]:
    for match in _TOKEN.finditer(text):
        if match["url"]:
            if candidate := _from_url(match["url"], in_config):
                yield candidate
        elif in_config or (match.start() and text[match.start() - 1] in "\"'`["):
            raw = match[0].strip("[]")
            if host := _host(raw):
                yield Candidate(host, in_config=in_config)
    if in_config:
        for match in _CONFIG_HOST.finditer(text):
            yield Candidate(match["host"].lower(), in_config=True)


def extract_references(
    tree: Path, paths: Iterable[str], *, secrets: Iterable[str] = ()
) -> tuple[Candidate, ...]:
    """Read a manifest's regular files, preferring configuration when the cap is reached."""
    entries = [(kind, Path(raw)) for raw in set(paths) if (kind := _file_kind(Path(raw)))]
    result: dict[tuple[str, str | None, int | None], Candidate] = {}
    remaining = _MAX_TOTAL_BYTES
    for kind, path in sorted(entries, key=lambda item: (item[0] != "config", item[1])):
        if not remaining:
            break
        source = tree / path
        size = source.stat().st_size
        if not 0 < size <= min(_MAX_FILE_BYTES, remaining):
            continue
        with source.open("rb") as stream:
            data = stream.read(size)
        remaining -= len(data)
        if b"\0" in data:
            continue
        for ref in _candidates(data.decode("utf-8", errors="replace"), in_config=kind == "config"):
            result.setdefault((ref.host, ref.scheme, ref.port), ref)
            if len(result) == MAX_REFERENCES:
                break
        if len(result) == MAX_REFERENCES:
            break
    # Never re-export a raw credential gitleaks already found, even within a hostname.
    forbidden = tuple(
        secret.lower() for secret in secrets if secret and len(secret) <= _MAX_HOST_LENGTH
    )
    return tuple(ref for ref in result.values() if not any(s in ref.host for s in forbidden))


_MIN_REVERSE_DNS_LABELS = 3
_MIN_TLD_LENGTH = 2
_MIN_HOSTNAME_LABELS = 2
_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


def _is_excluded_binary_host(host: str) -> bool:
    if host in _EXCLUDED_BINARY_HOSTS:
        return True
    return any(host.endswith(suffix) for suffix in _EXCLUDED_BINARY_TLDS)


def _is_binary_noise_hostname(host: str) -> bool:
    if _is_excluded_binary_host(host):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return addr.is_unspecified or addr == _LIMITED_BROADCAST
    labels = host.split(".")
    if len(labels) < _MIN_HOSTNAME_LABELS:
        return True
    tld = labels[-1]
    if len(tld) < _MIN_TLD_LENGTH or tld in _BINARY_NOISE_EXTENSIONS:
        return True
    return len(labels) >= _MIN_REVERSE_DNS_LABELS and host.startswith(_REVERSE_DNS_PREFIXES)


def _standalone_binary_candidates(text: str) -> Iterable[Candidate]:
    for raw_line in text.splitlines():
        stripped = raw_line.strip().strip("\"'")
        if not stripped or len(stripped) > _MAX_HOST_LENGTH + 8:
            continue
        m = _STANDALONE_HOST_PORT_RE.fullmatch(stripped)
        if m is None:
            continue
        raw_host = m["ipv6"] or m["bare_ipv6"] or m["host"]
        raw_port = m["ipv6_port"] or m["port"]
        if raw_host is None or (raw_port is not None and int(raw_port) > _MAX_PORT):
            continue
        host = _host(raw_host)
        if host is not None and not _is_binary_noise_hostname(host):
            yield Candidate(host, in_config=False)


def _binary_candidates(text: str, *, in_config: bool) -> Iterable[Candidate]:
    for match in _TOKEN.finditer(text):
        if match["url"]:
            candidate = _from_url(match["url"], in_config)
            if candidate is not None and not _is_excluded_binary_host(candidate.host):
                yield candidate
        elif in_config:
            host = _host(match[0].strip("[]"))
            if host is not None and not _is_binary_noise_hostname(host):
                yield Candidate(host, in_config=True)
    if in_config:
        for match in _CONFIG_HOST.finditer(text):
            host = match["host"].lower()
            if not _is_excluded_binary_host(host):
                yield Candidate(host, in_config=True)
    else:
        yield from _standalone_binary_candidates(text)


def extract_binary_references(
    sources: Iterable[tuple[Path, bool]], *, secrets: Iterable[str] = ()
) -> tuple[Candidate, ...]:
    """Extract bounded static endpoints from extracted binary string files."""
    ordered = sorted(sources, key=lambda item: (not item[1], item[0]))
    result: dict[tuple[str, str | None, int | None], Candidate] = {}
    remaining = _MAX_TOTAL_BYTES
    for source, in_config in ordered:
        if not remaining or len(result) == MAX_REFERENCES:
            break
        size = source.stat().st_size
        if not 0 < size <= min(_MAX_FILE_BYTES, remaining):
            continue
        with source.open("rb") as stream:
            data = stream.read(size)
        remaining -= len(data)
        if b"\0" in data:
            continue
        text = data.decode("utf-8", errors="replace")
        for ref in _binary_candidates(text, in_config=in_config):
            result.setdefault((ref.host, ref.scheme, ref.port), ref)
            if len(result) == MAX_REFERENCES:
                break
    forbidden = tuple(
        secret.lower() for secret in secrets if secret and len(secret) <= _MAX_HOST_LENGTH
    )
    return tuple(ref for ref in result.values() if not any(s in ref.host for s in forbidden))
