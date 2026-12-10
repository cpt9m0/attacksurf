"""GitHub App integration domain rules, value objects, and transport protocol (pure Python)."""

import hashlib
import hmac
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from attacksurf.domain.assets import normalize_repo

GITHUB_API_HOST = "api.github.com"
GITHUB_API_HOSTS = frozenset({GITHUB_API_HOST})
GITHUB_API_BASE_URL = "https://api.github.com"
GITHUB_OAUTH_HOST = "github.com"
GITHUB_OAUTH_TOKEN_URL = "https://github.com/login/oauth/access_token"  # noqa: S105
GITHUB_API_VERSION = "2022-11-28"
GITHUB_APP_URL_BASE = "https://github.com/apps"

# Session-bound OAuth/installation state lifetime (seconds).
STATE_TTL_SECONDS = 900
# GitHub requires App JWT exp <= 10 minutes; 9 minutes leaves margin for clock skew.
JWT_TTL_SECONDS = 540
JWT_CLOCK_SKEW_SECONDS = 60

MAX_GITHUB_ACCOUNT_LENGTH = 200
MAX_GITHUB_ACCOUNT_TYPE_LENGTH = 32
MAX_INSTALLATION_REPOS = 1000
MAX_SELECTED_REPOS_PER_IMPORT = 100

_GITHUB_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")
_STATE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_SHA256_SIG_RE = re.compile(r"^sha256=[0-9a-f]{64}$")


class InstallationStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    UNINSTALLED = "uninstalled"


class GitHubAppError(Exception):
    """Base for GitHub App errors mapped to safe user-facing HTTP responses."""


class GitHubAppNotConfigured(GitHubAppError):
    """The instance does not have GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY configured."""


class GitHubStateError(GitHubAppError):
    """Missing, forged, replayed, mismatched, or expired installation callback state."""


class GitHubInstallationNotFound(GitHubAppError):
    """No such installation in this organization (or another org's: never says which)."""


class GitHubInstallationConflict(GitHubAppError):
    """The GitHub App installation is already linked to another organization."""


class GitHubInstallationUnauthorized(GitHubAppError):
    """The authenticated GitHub user does not have access to the requested installation."""


class GitHubInstallationRevoked(GitHubAppError):
    """The GitHub App installation was uninstalled or suspended and cannot mint tokens."""

    def __init__(self, message: str, *, suspended: bool = False) -> None:
        super().__init__(message)
        self.suspended = suspended


class GitHubApiError(GitHubAppError):
    """Upstream GitHub API call failed; messages stay sanitized and never include secrets."""


@dataclass(frozen=True)
class GitHubAppInfo:
    app_id: int
    slug: str
    name: str


@dataclass(frozen=True)
class GitHubInstallationMeta:
    installation_id: int
    account_login: str
    account_type: str
    account_id: int | None = None
    suspended: bool = False


@dataclass(frozen=True)
class GitHubRepository:
    repo_id: int
    full_name: str
    default_branch: str
    private: bool
    archived: bool


@dataclass(frozen=True)
class InstallationToken:
    """Short-lived GitHub App installation access token. Never persist; masked in repr/str."""

    token: str
    expires_at: datetime

    def __repr__(self) -> str:
        return f"InstallationToken(token='***', expires_at={self.expires_at!r})"

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class OAuthUserToken:
    """Ephemeral GitHub user-to-server OAuth token used solely to verify installation ownership."""

    token: str

    def __repr__(self) -> str:
        return "OAuthUserToken(token='***')"

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class RepoFetchCredentials:
    """Per-job credentials seam returned by `services.github_app.mint_repo_fetch_token` (#90/#91).

    The installation token is minted on demand for one repository (`contents: read`), never
    stored in the database, and masked in string/repr representations.
    """

    token: InstallationToken
    installation_id: int
    full_name: str
    default_branch: str

    def __repr__(self) -> str:
        return (
            f"RepoFetchCredentials(installation_id={self.installation_id!r}, "
            f"full_name={self.full_name!r}, default_branch={self.default_branch!r}, "
            f"token={self.token!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class InstallationView:
    """Read model for a connected GitHub App installation (no secrets)."""

    id: UUID
    installation_id: int
    account: str
    account_type: str
    status: InstallationStatus
    created_at: datetime
    updated_at: datetime
    uninstalled_at: datetime | None


@dataclass(frozen=True)
class SelectableRepository:
    """One repository accessible to an installation, with whether it is already imported."""

    repo_id: int
    full_name: str
    asset_value: str
    default_branch: str
    private: bool
    archived: bool
    already_imported: bool


@dataclass(frozen=True)
class ImportReposResult:
    """Summary of importing selected GitHub repositories into `repo` assets."""

    imported: tuple[str, ...]
    reactivated: tuple[str, ...]
    already_active: tuple[str, ...]


class GitHubAppClient(Protocol):
    """Transport seam for GitHub App API calls (`https://api.github.com` + OAuth exchange)."""

    def get_app(self) -> GitHubAppInfo: ...

    def exchange_oauth_code(self, code: str) -> OAuthUserToken: ...

    def user_has_installation(self, user_token: OAuthUserToken, installation_id: int) -> bool: ...

    def user_is_installation_admin(
        self, user_token: OAuthUserToken, meta: GitHubInstallationMeta
    ) -> bool: ...

    def get_installation(self, installation_id: int) -> GitHubInstallationMeta: ...

    def mint_installation_token(
        self,
        installation_id: int,
        *,
        repository_ids: Sequence[int] | None = None,
        permissions: Mapping[str, str] | None = None,
    ) -> InstallationToken: ...

    def list_installation_repositories(
        self, token: InstallationToken
    ) -> tuple[GitHubRepository, ...]: ...

    def close(self) -> None: ...


def new_install_state() -> str:
    """Generate a high-entropy URL-safe state token for binding a GitHub install callback."""
    return secrets.token_urlsafe(32)


def verify_install_state(
    expected: str | None,
    received: str | None,
    *,
    issued_at: int | None,
    now: int,
) -> None:
    """Verify a session-bound callback `state` in constant time with TTL enforcement."""
    if (
        not isinstance(expected, str)
        or not isinstance(received, str)
        or not _STATE_TOKEN_RE.fullmatch(expected)
        or not _STATE_TOKEN_RE.fullmatch(received)
        or not hmac.compare_digest(expected, received)
    ):
        raise GitHubStateError("Invalid or missing GitHub installation state.")
    if not isinstance(issued_at, int) or now < issued_at or (now - issued_at) > STATE_TTL_SECONDS:
        raise GitHubStateError("GitHub installation state expired. Start the connection again.")


def validate_app_slug(slug: str) -> str:
    """Validate a GitHub App slug before embedding it in the fixed github.com install URL."""
    cleaned = slug.strip().lower()
    if not _GITHUB_SLUG_RE.fullmatch(cleaned):
        raise GitHubApiError("GitHub returned an invalid App slug.")
    return cleaned


def github_install_url(app_slug: str, state: str) -> str:
    """Build the fixed-origin GitHub App installation URL (no open-redirect surface)."""
    slug = validate_app_slug(app_slug)
    if not _STATE_TOKEN_RE.fullmatch(state):
        raise GitHubStateError("Invalid GitHub installation state.")
    return f"{GITHUB_APP_URL_BASE}/{slug}/installations/new?state={state}"


def github_repo_asset_value(full_name: str) -> str:
    """Normalize a GitHub `owner/name` repository into `github.com/owner/name`."""
    cleaned = full_name.strip()
    parts = cleaned.split("/")
    if len(parts) != 2 or not all(parts):  # noqa: PLR2004
        raise GitHubAppError("Repository must be in owner/name format.")
    return normalize_repo(f"github.com/{cleaned}")


def verify_webhook_signature(secret: str, payload: bytes, signature_header: str | None) -> bool:
    """Verify GitHub's `X-Hub-Signature-256` HMAC-SHA256 header in constant time."""
    if not secret or not signature_header:
        return False
    normalized = signature_header.strip().lower()
    if not _SHA256_SIG_RE.fullmatch(normalized):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, normalized)
