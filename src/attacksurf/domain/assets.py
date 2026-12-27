"""Assets: what an org owns or we discovered, and how values are normalized (pure Python)."""

import ipaddress
import re
import string
from collections.abc import Collection, Iterator, Mapping, Sequence
from enum import StrEnum
from urllib.parse import urlsplit

import idna

MAX_HOSTNAME_LENGTH = 253
MAX_URL_LENGTH = 2048
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_DEFAULT_PORTS = {"http": 80, "https": 443}
# Anything a browser would percent-encode or strip; never valid inside a stored URL value.
_UNSAFE_URL_CHARS = re.compile(r"[\x00-\x20\x7f]")
_PERCENT_ENCODED = re.compile(r"%([0-9A-Fa-f]{2})")
# Characters RFC 3986 doesn't allow in a path or query (incl. non-ASCII and a "%" that
# doesn't start an escape); they get UTF-8 percent-encoded, as browsers do.
_NOT_URI_CHAR = re.compile(r"%(?![0-9A-Fa-f]{2})|[^A-Za-z0-9\-._~!$&'()*+,;=:@/?%]")
_UNRESERVED = frozenset(string.ascii_letters + string.digits + "-._~")
# ADR 0017: a fetch URL is rebuilt from these segments, so they carry nothing a URL could
# reinterpret (no "%", "@", ":" or "?") and can't be "." or ".." (they start alphanumeric).
_REPO_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
# "upload" has no dot, so it can never be mistaken for (or collide with) a remote host.
UPLOAD_PREFIX = "upload/"
MAX_UPLOAD_NAME_LENGTH = 64
_UPLOAD_NAME = re.compile(rf"[a-z0-9][a-z0-9._-]{{0,{MAX_UPLOAD_NAME_LENGTH - 1}}}")
# A binary has no name of its own: it is identified by the SHA-256 of its bytes (#101).
BINARY_PREFIX = "sha256:"
_BINARY_VALUE = re.compile(BINARY_PREFIX + r"[0-9a-f]{64}")
_ARCHIVE_SUFFIX = re.compile(r"\.(zip|tgz|tbz2|txz|tar(\.(gz|bz2|xz))?)$")
MAX_TAG_LENGTH = 50  # matches `assets.tags` element size
MAX_ASSET_TAGS = 20
MAX_RAW_TAG_INPUT = 100
# Owned by AI exposure summaries (ADR 0030): reserved so manual edits never fight AI updates.
NOTABLE_TAG = "notable"
RESERVED_ASSET_TAGS = frozenset({NOTABLE_TAG})
_TAG_PATTERN = re.compile(rf"^[a-z0-9][a-z0-9._:-]{{0,{MAX_TAG_LENGTH - 1}}}$")


class AssetType(StrEnum):
    DOMAIN = "domain"  # a root domain the org registers
    SUBDOMAIN = "subdomain"
    IP = "ip"
    URL = "url"
    REPO = "repo"
    BINARY = "binary"


class AssetSource(StrEnum):
    USER = "user"
    DISCOVERED = "discovered"


class RelationKind(StrEnum):
    RESOLVES_TO = "resolves_to"
    CNAME_TO = "cname_to"
    SUBDOMAIN_OF = "subdomain_of"
    SERVES = "serves"
    REFERENCES = "references"


class AssetError(Exception):
    """Base for asset errors that `web/` maps to user-facing messages."""


class InvalidAssetValue(AssetError):
    pass


class AssetNotFound(AssetError):
    """The asset doesn't exist or belongs to another org (never says which)."""


class DomainAlreadyAdded(AssetError):
    """The org already has this domain as an active root."""


class UrlAlreadyAdded(AssetError):
    """The org already has this URL as an active user-added asset."""


class AssetReassigned(AssetError):
    """An asset moved under a more specific root domain while a job was in flight."""


def normalize_asset_value(asset_type: AssetType, raw: str) -> str:
    """Canonical form used for storage and the `(org_id, type, value)` uniqueness."""
    match asset_type:
        case AssetType.DOMAIN | AssetType.SUBDOMAIN:
            return normalize_hostname(raw)
        case AssetType.IP:
            return normalize_ip(raw)
        case AssetType.URL:
            return normalize_url(raw)
        case AssetType.REPO:
            return normalize_repo(raw)
        case AssetType.BINARY:
            return normalize_binary(raw)


def normalize_hostname(raw: str) -> str:
    """Lowercase ASCII (punycode) hostname without trailing dot, e.g. `xn--bcher-kva.example`."""
    # No str.lower() first: UTS46 does the case mapping, and Python's context-sensitive
    # lowercasing differs from it (a word-final capital sigma becomes final, not small, sigma).
    name = raw.strip()
    if not name.removesuffix("."):
        raise InvalidAssetValue("Enter a domain name.")
    if _is_ip(name.removesuffix(".")):
        raise InvalidAssetValue(f"{name!r} is an IP address, not a domain.")
    try:
        # UTS46 mapping + IDNA2008; stdlib "idna" codec is IDNA2003 and mishandles e.g. "ß".
        # The root dot is dropped only after mapping: UTS46 also maps e.g. "。" to ".".
        ascii_name = idna.encode(name, uts46=True).decode("ascii").removesuffix(".")
    except idna.IDNAError as exc:
        raise InvalidAssetValue(f"{raw.strip()!r} is not a valid domain name.") from exc
    labels = ascii_name.split(".")
    if (
        len(ascii_name) > MAX_HOSTNAME_LENGTH
        or len(labels) < 2  # noqa: PLR2004
        or not all(_LABEL.fullmatch(label) for label in labels)
        or labels[-1].isdigit()
    ):
        raise InvalidAssetValue(f"{raw.strip()!r} is not a valid domain name.")
    return ascii_name


def normalize_ip(raw: str) -> str:
    """Canonical IPv4/IPv6 text (`ipaddress` compression). Zone IDs are rejected."""
    value = raw.strip()
    if "%" in value:
        raise InvalidAssetValue("IPv6 zone IDs are not allowed.")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise InvalidAssetValue(f"{value!r} is not a valid IP address.") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        # Python 3.13 prints these dotted, 3.12 in hex: pin one form so stored values (and
        # uniqueness) don't depend on the interpreter version.
        return f"::ffff:{address.ipv4_mapped}"
    return str(address)


def normalize_url(raw: str) -> str:
    """`scheme://host[:port]/path[?query]`: http(s) only, no credentials, no fragment."""
    value = raw.strip()
    if _UNSAFE_URL_CHARS.search(value):
        raise InvalidAssetValue("URLs can't contain spaces or control characters.")
    try:
        parts = urlsplit(value)
    except ValueError as exc:  # e.g. unbalanced or IPv4-in-brackets hosts: "http://[::1"
        raise InvalidAssetValue("The URL is malformed.") from exc
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise InvalidAssetValue("Only http and https URLs are supported.")
    if parts.username is not None or parts.password is not None:
        # Never store credentials that came embedded in a URL.
        raise InvalidAssetValue("URLs must not contain credentials.")
    if not parts.hostname:
        raise InvalidAssetValue("The URL has no host.")
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidAssetValue("The URL has an invalid port.") from exc

    host = _normalize_url_host(parts.netloc, parts.hostname)
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        host = f"{host}:{port}"
    try:
        path = _remove_dot_segments(_normalize_percent_encoding(parts.path))
        query = _normalize_percent_encoding(parts.query)
    except UnicodeEncodeError as exc:  # lone surrogates
        raise InvalidAssetValue("The URL is malformed.") from exc
    url = f"{scheme}://{host}{path}"
    # An empty query ("/?") is a distinct URI from no query ("/"), but urlsplit drops the "?".
    if query or "?" in value.partition("#")[0]:
        url = f"{url}?{query}"
    if len(url) > MAX_URL_LENGTH:
        raise InvalidAssetValue(f"URLs can be at most {MAX_URL_LENGTH} characters.")
    return url


def normalize_repo(raw: str) -> str:
    """`host/owner/name` for a remote repository, `upload/<name>` for an uploaded archive.

    Never a URL (ADR 0017): no scheme, credentials, port, query, fragment or `.git` is stored.
    """
    value = raw.strip()
    if value.startswith(UPLOAD_PREFIX):
        if not _UPLOAD_NAME.fullmatch(value.removeprefix(UPLOAD_PREFIX)):
            raise InvalidAssetValue("That is not a valid upload name.")
        return value
    host, _, path = value.removeprefix("https://").partition("/")
    segments = path.removesuffix("/").removesuffix(".git").split("/")
    # A name still ending in ".git" ("b.git.git", "b.GIT") would normalize to another value on
    # the next pass, and the fetcher appends ".git" itself.
    if (
        len(segments) < 2  # noqa: PLR2004
        or not all(_REPO_SEGMENT.fullmatch(s) for s in segments)
        or segments[-1].lower().endswith(".git")
    ):
        raise InvalidAssetValue("Enter a repository as host/owner/name, like github.com/acme/app.")
    # Rejects ports, "user@host", other schemes ("ssh:") and single-label hosts.
    repo = f"{normalize_hostname(host)}/{'/'.join(segments)}"
    if len(repo) > MAX_URL_LENGTH:
        raise InvalidAssetValue(f"Repository paths can be at most {MAX_URL_LENGTH} characters.")
    return repo


def normalize_binary(raw: str) -> str:
    """`sha256:<64 lowercase hex>`: the digest of the binary's bytes, never its file name."""
    value = raw.strip().lower()
    if not _BINARY_VALUE.fullmatch(value):
        raise InvalidAssetValue("A binary is identified as sha256:<64 hex digits>.")
    return value


def normalize_tag(raw: str) -> str:
    """Trim, lowercase, and validate a single user-managed asset tag."""
    tag = raw.strip().lower()
    if not tag:
        raise InvalidAssetValue("Tags cannot be blank.")
    if len(tag) > MAX_TAG_LENGTH:
        raise InvalidAssetValue(f"Tags can be at most {MAX_TAG_LENGTH} characters.")
    if tag in RESERVED_ASSET_TAGS:
        raise InvalidAssetValue(f'The "{tag}" tag is reserved for AI exposure summaries.')
    if _TAG_PATTERN.fullmatch(tag) is None:
        raise InvalidAssetValue(
            "Tags may contain letters, numbers, hyphens, underscores, dots, and colons, "
            "and must start with a letter or number."
        )
    return tag


def normalize_asset_tags(raw_tags: Sequence[str]) -> tuple[str, ...]:
    """Normalize, deduplicate preserving order, and enforce the per-asset tag cap."""
    if len(raw_tags) > MAX_RAW_TAG_INPUT:
        raise InvalidAssetValue(f"An asset can have at most {MAX_ASSET_TAGS} tags.")
    normalized = tuple(dict.fromkeys(normalize_tag(item) for item in raw_tags))
    if len(normalized) > MAX_ASSET_TAGS:
        raise InvalidAssetValue(f"An asset can have at most {MAX_ASSET_TAGS} tags.")
    return normalized


def parse_tag_input(raw: str) -> list[str]:
    """Split comma-separated tag form input, ignoring blank segments and outer whitespace."""
    return [part.strip() for part in raw.split(",") if part.strip()]


def upload_repo_value(filename: str) -> str:
    """The repo asset value for an uploaded archive: a bounded slug of its file name.

    The file name is attacker-chosen, so only its last path component survives, lowercased,
    without the archive extension, and anything outside `[a-z0-9._-]` becomes "-".
    """
    base = re.split(r"[/\\]", filename.strip())[-1].lower()
    slug = re.sub(r"[^a-z0-9._-]+", "-", _ARCHIVE_SUFFIX.sub("", base))
    slug = slug.lstrip("-._")[:MAX_UPLOAD_NAME_LENGTH].rstrip("-._")
    return UPLOAD_PREFIX + (slug or "archive")


def hostname_is_under(host: str, root: str) -> bool:
    """Whether normalized hostname `host` equals `root` or is a subdomain beneath it."""
    return host == root or host.endswith(f".{root}")


def hostname_strictly_under(host: str, root: str) -> bool:
    """Whether normalized hostname `host` is a strict subdomain beneath `root`."""
    return host.endswith(f".{root}")


def hostname_suffixes(host: str) -> Iterator[str]:
    """Yield normalized `host` and each multi-label ancestor suffix from most specific up."""
    current = host
    while "." in current:
        yield current
        current = current.partition(".")[2]


def strict_hostname_suffixes(host: str) -> tuple[str, ...]:
    """Return multi-label ancestor suffixes strictly shorter than `host`."""
    suffixes = tuple(hostname_suffixes(host))
    return suffixes[1:]


def most_specific_root(host: str, roots: Collection[str]) -> str | None:
    """Return the longest root in `roots` covering `host`, or None."""
    matches = [root for root in roots if hostname_is_under(host, root)]
    return max(matches, key=len) if matches else None


def enclosing_root_value(root: str, roots: Collection[str]) -> str | None:
    """Return the closest active root in `roots` strictly enclosing `root`, or None."""
    matches = [candidate for candidate in roots if hostname_strictly_under(root, candidate)]
    return max(matches, key=len) if matches else None


def url_hostname(url: str) -> str | None:
    """Extract the normalized hostname of a stored URL, or None for IP-literal URLs."""
    host = urlsplit(url).hostname
    if not host or _is_ip(host):
        return None
    return host.rstrip(".").lower()


def is_fetched_repository(details: Mapping[str, object] | None) -> bool:
    """Whether a repo asset's stored snapshot is a fetched Git pack, not an uploaded archive.

    Only a successful `fetch.repository` records `details["repo"]["commit_sha"]`; an upload
    records `details["upload"]`. A fetched snapshot is analyzed through the verified fetch
    workflow.
    """
    repo = details.get("repo") if isinstance(details, Mapping) else None
    if not isinstance(repo, Mapping):
        return False
    commit = repo.get("commit_sha")
    return isinstance(commit, str) and bool(commit)


def _normalize_url_host(netloc: str, hostname: str) -> str:
    if "[" in netloc:
        # Brackets mean an IPv6 literal. Anything else in them (IPvFuture "[v1.foo]") would
        # otherwise be stored as the unrelated DNS name "v1.foo".
        if not _is_ipv6(hostname):
            raise InvalidAssetValue("Only IPv6 addresses may appear in brackets.")
        return f"[{normalize_ip(hostname)}]"
    # From netloc, not `hostname`: urlsplit lowercases that with str.lower(), which UTS46
    # would map differently (see normalize_hostname). Credentials were rejected already.
    host = netloc.partition(":")[0]
    if _is_ip(host):
        return normalize_ip(host)
    return normalize_hostname(host)


def _normalize_percent_encoding(component: str) -> str:
    """RFC 3986 6.2.2 (+ RFC 3987 3.1 for IRIs): percent-encode what isn't allowed, decode
    unreserved characters, uppercase the hex of everything else.

    Otherwise `/%7Ealice` and `/~alice` (or `/café` and `/caf%C3%A9`, `/a|b` and `/a%7Cb`)
    would be two assets for the same resource.
    """

    def encode(match: re.Match[str]) -> str:
        return "".join(f"%{byte:02X}" for byte in match.group().encode())

    def canonical(match: re.Match[str]) -> str:
        char = chr(int(match.group(1), 16))
        return char if char in _UNRESERVED else f"%{match.group(1).upper()}"

    return _PERCENT_ENCODED.sub(canonical, _NOT_URI_CHAR.sub(encode, component))


def _remove_dot_segments(path: str) -> str:
    """RFC 3986 5.2.4 for an absolute path: `/a/./b/../c` -> `/a/c`. Empty path -> `/`."""
    segments = path.split("/")[1:]
    output: list[str] = []
    for segment in segments:
        if segment == "..":
            if output:
                output.pop()
        elif segment != ".":
            output.append(segment)
    if segments and segments[-1] in {".", ".."}:
        output.append("")  # "/a/b/.." -> "/a/", not "/a"
    return "/" + "/".join(output)


def _is_ipv6(value: str) -> bool:
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return True


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True
