"""Repository fetching over git smart HTTP: pure rules, target parsing, and ports (ADR 0017).

Everything here is pure Python with no network, DB or SDK imports. `infra.scope_guard` enforces
these rules through `ScopeGuard.check_fetch`, and `infra.git_fetcher` drives dulwich over the
separate streaming `GitTransport` port.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from urllib.parse import urlsplit
from uuid import UUID

from attacksurf.domain.assets import (
    MAX_URL_LENGTH,
    UPLOAD_PREFIX,
    InvalidAssetValue,
    normalize_hostname,
    normalize_repo,
)
from attacksurf.domain.jobs import JobError, TransientJobError
from attacksurf.domain.scanners import AssetRef

# Fixed forge allowlist in code (ADR 0017): exact hostname match, never a setting or user input.
ALLOWED_GIT_HOSTS: frozenset[str] = frozenset({"github.com", "gitlab.com"})
# Only github.com may ever receive a transport-injected Authorization header (#91, ADR 0017).
GIT_AUTH_ALLOWED_HOST = "github.com"

# Protocol & resource bounds from ADR 0017.
GIT_UPLOAD_PACK_ADVERTISEMENT_CT = "application/x-git-upload-pack-advertisement"
GIT_UPLOAD_PACK_RESULT_CT = "application/x-git-upload-pack-result"
GIT_REF_ADVERTISEMENT_MAX_BYTES = 8 * 1024 * 1024
GIT_STALL_TIMEOUT_SECONDS = 30.0
DEFAULT_REPO_HISTORY_DEPTH = 50
MAX_REPO_HISTORY_DEPTH = 500
DEFAULT_REPO_FETCH_TIMEOUT_SECONDS = 180
# Strictly below Celery's 300 s soft time limit so cleanup finishes before task termination.
MAX_REPO_FETCH_TIMEOUT_SECONDS = 270
DEFAULT_REPO_MAX_BODY_BYTES = 256 * 1024 * 1024

_MAX_REPO_SEGMENTS = 20
_MAX_REF_LENGTH = 256
_REPO_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_UNSAFE_URL_CHARS = re.compile(r"[\x00-\x20\x7f]")
_UNSAFE_REF_CHARS = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]")
_GIT_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


class GitFetchError(JobError):
    """A permanent repository fetch failure with a safe user-facing message (no tokens/URLs)."""


class GitFetchTransientError(TransientJobError):
    """A transient network or upstream error during fetch: eligible for Celery retry."""


@dataclass(frozen=True)
class GitRepoTarget:
    """Validated remote repository identity; URLs are always rebuilt from `host` and `path`."""

    host: str
    path: str

    @property
    def canonical(self) -> str:
        """Stored `Asset.value` form (`host/path`, never a URL or `.git` suffix)."""
        return f"{self.host}/{self.path}"

    @property
    def base_url(self) -> str:
        return f"https://{self.host}/{self.path}.git"

    @property
    def info_refs_url(self) -> str:
        return f"{self.base_url}/info/refs?service=git-upload-pack"

    @property
    def upload_pack_url(self) -> str:
        return f"{self.base_url}/git-upload-pack"


@dataclass(frozen=True)
class GitFetchResult:
    """Metadata produced by a completed smart-HTTP pack fetch."""

    commit_sha: str
    resolved_ref: str
    observed_at: datetime
    is_default_branch: bool = True


class GitResponseStream(Protocol):
    """Bounded, streaming smart-HTTP response body."""

    @property
    def status_code(self) -> int: ...

    @property
    def content_type(self) -> str | None: ...

    @property
    def headers(self) -> Mapping[str, str]: ...

    def read(self, size: int = 65536) -> bytes:
        """Read up to `size` bytes (exact `size` unless EOF is reached)."""
        ...

    def close(self) -> None: ...


class GitTransport(Protocol):
    """Separate streaming port handed only to the git fetcher (ADR 0017).

    Permits only `GET /<path>.git/info/refs?service=git-upload-pack` and
    `POST /<path>.git/git-upload-pack` for the single validated `GitRepoTarget`.
    """

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        max_response_bytes: int,
    ) -> GitResponseStream: ...

    def close(self) -> None: ...


@dataclass(frozen=True)
class FetchGrant:
    """Authorized target and transport returned by `ScopeGuard.check_fetch`."""

    target: GitRepoTarget
    transport: GitTransport


class RepoFetchGate(Protocol):
    """ScopeGuard entry point for fetching `repo` assets (ADR 0017)."""

    def check_fetch(
        self,
        asset: AssetRef,
        *,
        authorization: str | None = None,
        max_body_bytes: int = DEFAULT_REPO_MAX_BODY_BYTES,
        total_timeout_seconds: float = DEFAULT_REPO_FETCH_TIMEOUT_SECONDS,
        stall_timeout_seconds: float = GIT_STALL_TIMEOUT_SECONDS,
    ) -> FetchGrant: ...


class AuthorizationProvider(Protocol):
    """Optional per-job auth-header supplier seam for authenticated forges (#91)."""

    def __call__(self, org_id: UUID, asset_id: UUID, asset: AssetRef, /) -> str | None: ...


class RepoFetcher(Protocol):
    """Executes one shallow smart-HTTP pack fetch over a granted `FetchGrant`."""

    def fetch(
        self,
        grant: FetchGrant,
        *,
        ref: str | None,
        depth: int,
        write_pack: Callable[[bytes], int],
    ) -> GitFetchResult: ...


def parse_repo_url(raw: str) -> GitRepoTarget:
    """Validate a user-supplied public `https://` git URL and return its canonical target.

    Enforces ADR 0017: HTTPS only, no credentials, no explicit port, no query or fragment,
    valid public hostname, strict path segments (no `.`, `..`, `%`, or unsafe chars).
    Error messages never echo credentials.
    """
    if _CONTROL_CHARS.search(raw):
        raise InvalidAssetValue("Repository URLs can't contain spaces or control characters.")
    value = raw.strip(" ")
    if not value:
        raise InvalidAssetValue("Enter a public HTTPS repository URL.")
    if _UNSAFE_URL_CHARS.search(value):
        raise InvalidAssetValue("Repository URLs can't contain spaces or control characters.")
    if len(value) > MAX_URL_LENGTH:
        raise InvalidAssetValue(f"Repository URLs can be at most {MAX_URL_LENGTH} characters.")
    if "\\" in value:
        raise InvalidAssetValue("Repository URLs can't contain backslashes.")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise InvalidAssetValue("That is not a valid repository URL.") from None
    if parts.scheme.lower() != "https":
        raise InvalidAssetValue("Only https:// repository URLs are supported.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise InvalidAssetValue("Repository URLs must not contain credentials.")
    if not parts.hostname:
        raise InvalidAssetValue("The repository URL has no host.")
    if ":" in parts.netloc:
        raise InvalidAssetValue("Repository URLs must not specify a port.")
    if parts.query or parts.fragment or "?" in value or "#" in value:
        raise InvalidAssetValue("Repository URLs must not contain a query string or fragment.")
    host = normalize_hostname(parts.netloc)
    raw_path = parts.path.removeprefix("/")
    return _build_target(host, raw_path)


def parse_repo_target(stored: str) -> GitRepoTarget:
    """Parse a stored `Asset.value` (`host/path`) before rebuilding smart-HTTP URLs.

    Rejects uploaded archives (`upload/...`) and anything carrying schemes, credentials,
    ports, query/fragment, dot segments, or characters outside the ADR 0017 segment grammar.
    """
    value = stored.strip()
    if not value or value.startswith(UPLOAD_PREFIX):
        raise InvalidAssetValue("Only remote git repositories can be fetched.")
    if _UNSAFE_URL_CHARS.search(value) or "\\" in value:
        raise InvalidAssetValue("That is not a valid repository target.")
    if any(ch in value for ch in (":", "@", "?", "#")):
        raise InvalidAssetValue("That is not a valid repository target.")
    host_raw, sep, raw_path = value.partition("/")
    if not sep or not host_raw or not raw_path:
        raise InvalidAssetValue("That is not a valid repository target.")
    host = normalize_hostname(host_raw)
    if raw_path.endswith("/") or raw_path.lower().endswith(".git"):
        raise InvalidAssetValue("That is not a valid repository target.")
    target = _build_target(host, raw_path, allow_git_suffix=False)
    if target.canonical != value:
        raise InvalidAssetValue("That is not a valid repository target.")
    return target


def validate_git_ref(raw: str | None) -> str | None:
    """Validate an optional git ref name (`HEAD` or `refs/...`); blank returns None."""
    if raw is None:
        return None
    value = raw.strip()
    if not value:
        return None
    if len(value) > _MAX_REF_LENGTH:
        raise InvalidAssetValue(f"Git ref names can be at most {_MAX_REF_LENGTH} characters.")
    if not value.isascii() or _UNSAFE_REF_CHARS.search(value):
        raise InvalidAssetValue("That is not a valid git ref name.")
    if value == "HEAD":
        return value
    if not value.startswith("refs/"):
        raise InvalidAssetValue(
            "Enter a full ref name like refs/heads/main, or leave blank for the default branch."
        )
    if (
        ".." in value
        or "//" in value
        or "@{" in value
        or value.endswith(("/", "."))
        or value.endswith(".lock")
    ):
        raise InvalidAssetValue("That is not a valid git ref name.")
    parts = value.split("/")
    if len(parts) < 3 or any(  # noqa: PLR2004
        not part or part.startswith(".") or part.endswith(".") or part.endswith(".lock")
        for part in parts
    ):
        raise InvalidAssetValue("That is not a valid git ref name.")
    return value


def is_valid_commit_sha(value: str) -> bool:
    """True for a lowercase 40-char SHA-1 or 64-char SHA-256 hex commit object ID."""
    return _GIT_SHA.fullmatch(value) is not None and value != "0" * len(value)


def _build_target(host: str, raw_path: str, *, allow_git_suffix: bool = True) -> GitRepoTarget:
    trimmed = raw_path
    if allow_git_suffix:
        trimmed = trimmed.removesuffix("/").removesuffix(".git")
    segments = trimmed.split("/")
    if (
        len(segments) < 2  # noqa: PLR2004
        or len(segments) > _MAX_REPO_SEGMENTS
        or not all(_REPO_SEGMENT.fullmatch(segment) for segment in segments)
        or segments[-1].lower().endswith(".git")
    ):
        raise InvalidAssetValue(
            "Enter a repository URL like https://github.com/owner/repo or "
            "https://gitlab.com/group/repo."
        )
    canonical = normalize_repo(f"{host}/{'/'.join(segments)}")
    norm_host, _, norm_path = canonical.partition("/")
    return GitRepoTarget(host=norm_host, path=norm_path)
