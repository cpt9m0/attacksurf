"""GitHub App API client over the SSRF-pinned SafeHttpClient (`api.github.com` services grant).

Signs short-lived RS256 App JWTs using PyJWT and talks strictly to `https://api.github.com`
with DNS public-address pinning and zero redirects (so Authorization headers never leave
`api.github.com`). Installation tokens are minted on demand and never persisted or logged.
"""

import json
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

import jwt
from pydantic import SecretStr

from attacksurf.config import Settings
from attacksurf.domain.github_app import (
    GITHUB_API_BASE_URL,
    GITHUB_API_HOST,
    GITHUB_API_HOSTS,
    GITHUB_API_VERSION,
    JWT_CLOCK_SKEW_SECONDS,
    JWT_TTL_SECONDS,
    MAX_GITHUB_ACCOUNT_LENGTH,
    MAX_GITHUB_ACCOUNT_TYPE_LENGTH,
    MAX_INSTALLATION_REPOS,
    GitHubApiError,
    GitHubAppInfo,
    GitHubAppNotConfigured,
    GitHubInstallationMeta,
    GitHubInstallationRevoked,
    GitHubRepository,
    InstallationToken,
    validate_app_slug,
)
from attacksurf.domain.net import HttpBody
from attacksurf.domain.scanners import ScannerGrant
from attacksurf.domain.scope import (
    HttpPermission,
    ScopeError,
    check_addresses,
    check_public_hostname,
)
from attacksurf.infra import public_suffix
from attacksurf.infra.http import AddressResolver, SafeHttpClient

# Declared ScopeGuard services grant for `api.github.com` (#90).
GITHUB_API_GRANT = ScannerGrant(
    http=HttpPermission.SERVICES,
    http_hosts=GITHUB_API_HOSTS,
    dns_lookups=2,
)

MAX_GITHUB_API_BYTES = 2 * 1024 * 1024
_REPOS_PER_PAGE = 100
_MAX_REPO_PAGES = MAX_INSTALLATION_REPOS // _REPOS_PER_PAGE
_HTTP_OK = 200
_HTTP_CREATED = 201
_HTTP_FORBIDDEN = 403
_HTTP_NOT_FOUND = 404


class GitHubApiHttpClient(Protocol):
    """Minimal HTTP transport subset needed by `HttpGitHubAppClient` (fixture-testable)."""

    def get(
        self, url: str, *, limit: int, headers: Mapping[str, str] | None = None
    ) -> HttpBody: ...

    def post(
        self,
        url: str,
        *,
        limit: int,
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
    ) -> HttpBody: ...

    def close(self) -> None: ...


class _PublicAddressResolver:
    """Validate public hostname and resolved IP ranges on every GitHub API lookup (SSRF guard)."""

    def __init__(self, resolver: AddressResolver) -> None:
        self._resolver = resolver

    def resolve_name(self, host: str) -> tuple[str, ...]:
        cleaned = check_public_hostname(host, public_suffix.classify(host))
        return tuple(
            str(address) for address in check_addresses(self._resolver.resolve_name(cleaned))
        )


def _github_api_url_allowed(url: str) -> bool:
    """Allow only HTTPS requests to exact host `api.github.com` on port 443 without credentials."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    host = (parts.hostname or "").strip().lower().rstrip(".")
    return (
        parts.scheme == "https"
        and host == GITHUB_API_HOST
        and port in {None, 443}
        and parts.username is None
        and parts.password is None
    )


def build_github_api_http_client(
    resolver: AddressResolver, *, user_agent: str | None = None
) -> SafeHttpClient:
    """Return a SafeHttpClient pinned to `https://api.github.com` with zero redirects."""
    return SafeHttpClient(
        _PublicAddressResolver(resolver),
        redirect_allowed=_github_api_url_allowed,
        max_redirects=0,
        timeout_seconds=10.0,
        max_request_seconds=20.0,
        max_body_bytes=MAX_GITHUB_API_BYTES,
        user_agent=user_agent,
        allow_post=True,
    )


def sign_app_jwt(app_id: str, private_key_pem: str, *, now: int | None = None) -> str:
    """Sign a short-lived RS256 GitHub App JWT (`iat` backdated 60 s, `exp` +9 min)."""
    ts = int(time.time()) if now is None else now
    payload = {
        "iat": ts - JWT_CLOCK_SKEW_SECONDS,
        "exp": ts + JWT_TTL_SECONDS,
        "iss": app_id,
    }
    try:
        return jwt.encode(payload, private_key_pem, algorithm="RS256")
    except Exception as exc:  # never surface key material in exception messages
        raise GitHubApiError("Failed to sign GitHub App credentials.") from exc


class HttpGitHubAppClient:
    """GitHub App API adapter over `GitHubApiHttpClient` (`https://api.github.com` only)."""

    def __init__(
        self,
        *,
        app_id: str,
        private_key_pem: SecretStr,
        http: GitHubApiHttpClient,
    ) -> None:
        self._app_id = app_id
        self._private_key_pem = private_key_pem
        self._http = http

    def close(self) -> None:
        self._http.close()

    def get_app(self) -> GitHubAppInfo:
        data = self._request_json(
            "GET",
            f"{GITHUB_API_BASE_URL}/app",
            auth_token=self._app_jwt(),
            expected_status=_HTTP_OK,
        )
        raw_id = data.get("id")
        raw_slug = data.get("slug")
        raw_name = data.get("name")
        if (
            not isinstance(raw_id, int)
            or isinstance(raw_id, bool)
            or raw_id <= 0
            or not isinstance(raw_slug, str)
            or not isinstance(raw_name, str)
            or not raw_name.strip()
        ):
            raise GitHubApiError("GitHub returned an unexpected App response.")
        slug = validate_app_slug(raw_slug)
        return GitHubAppInfo(app_id=raw_id, slug=slug, name=raw_name.strip()[:200])

    def get_installation(self, installation_id: int) -> GitHubInstallationMeta:
        if installation_id <= 0:
            raise GitHubApiError("Invalid GitHub installation ID.")
        data = self._request_json(
            "GET",
            f"{GITHUB_API_BASE_URL}/app/installations/{installation_id}",
            auth_token=self._app_jwt(),
            expected_status=_HTTP_OK,
            not_found_revoked=True,
        )
        raw_id = data.get("id")
        account = data.get("account")
        if (
            not isinstance(raw_id, int)
            or isinstance(raw_id, bool)
            or raw_id != installation_id
            or not isinstance(account, dict)
        ):
            raise GitHubApiError("GitHub returned an unexpected installation response.")
        login = account.get("login")
        account_type = account.get("type")
        if (
            not isinstance(login, str)
            or not login.strip()
            or not isinstance(account_type, str)
            or not account_type.strip()
        ):
            raise GitHubApiError("GitHub returned an installation without an account.")
        suspended = data.get("suspended_at") is not None
        return GitHubInstallationMeta(
            installation_id=raw_id,
            account_login=login.strip()[:MAX_GITHUB_ACCOUNT_LENGTH],
            account_type=account_type.strip()[:MAX_GITHUB_ACCOUNT_TYPE_LENGTH],
            suspended=suspended,
        )

    def mint_installation_token(
        self,
        installation_id: int,
        *,
        repositories: Sequence[str] | None = None,
        permissions: Mapping[str, str] | None = None,
    ) -> InstallationToken:
        if installation_id <= 0:
            raise GitHubApiError("Invalid GitHub installation ID.")
        payload: dict[str, Any] = {}
        if repositories is not None:
            payload["repositories"] = list(repositories)
        if permissions is not None:
            payload["permissions"] = dict(permissions)
        raw_body = json.dumps(payload).encode("utf-8") if payload else b""
        data = self._request_json(
            "POST",
            f"{GITHUB_API_BASE_URL}/app/installations/{installation_id}/access_tokens",
            auth_token=self._app_jwt(),
            expected_status=_HTTP_CREATED,
            body=raw_body,
            not_found_revoked=True,
            forbidden_revoked=True,
        )
        token = data.get("token")
        raw_expires = data.get("expires_at")
        if not isinstance(token, str) or not token.strip() or not isinstance(raw_expires, str):
            raise GitHubApiError("GitHub returned an unexpected installation token response.")
        expires_at = _parse_iso_utc(raw_expires)
        if expires_at is None:
            raise GitHubApiError("GitHub returned an invalid token expiry timestamp.")
        return InstallationToken(token=token, expires_at=expires_at)

    def list_installation_repositories(
        self, token: InstallationToken
    ) -> tuple[GitHubRepository, ...]:
        repos: list[GitHubRepository] = []
        seen_ids: set[int] = set()
        for page in range(1, _MAX_REPO_PAGES + 1):
            url = (
                f"{GITHUB_API_BASE_URL}/installation/repositories"
                f"?per_page={_REPOS_PER_PAGE}&page={page}"
            )
            data = self._request_json(
                "GET",
                url,
                auth_token=token.token,
                expected_status=_HTTP_OK,
                not_found_revoked=True,
            )
            raw_repos = data.get("repositories")
            if not isinstance(raw_repos, list):
                raise GitHubApiError("GitHub returned an unexpected repositories list.")
            for item in raw_repos:
                parsed = _parse_repository(item)
                if parsed is not None and parsed.repo_id not in seen_ids:
                    seen_ids.add(parsed.repo_id)
                    repos.append(parsed)
                    if len(repos) >= MAX_INSTALLATION_REPOS:
                        return tuple(repos)
            total_count = data.get("total_count")
            if len(raw_repos) < _REPOS_PER_PAGE:
                break
            if isinstance(total_count, int) and len(repos) >= total_count:
                break
        return tuple(repos)

    def _app_jwt(self) -> str:
        return sign_app_jwt(self._app_id, self._private_key_pem.get_secret_value())

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        auth_token: str,
        expected_status: int,
        body: bytes = b"",
        not_found_revoked: bool = False,
        forbidden_revoked: bool = False,
    ) -> dict[str, Any]:
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {auth_token}",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        }
        if method == "POST" and body:
            headers["Content-Type"] = "application/json"
        try:
            if method == "POST":
                response = self._http.post(
                    url, limit=MAX_GITHUB_API_BYTES, body=body, headers=headers
                )
            else:
                response = self._http.get(url, limit=MAX_GITHUB_API_BYTES, headers=headers)
        except ScopeError as exc:
            raise GitHubApiError("GitHub API request could not be completed.") from exc
        if response.truncated:
            raise GitHubApiError("GitHub API response exceeded the maximum size.")
        if response.status_code == _HTTP_NOT_FOUND and not_found_revoked:
            raise GitHubInstallationRevoked(
                "This GitHub App installation was uninstalled or is no longer accessible."
            )
        if response.status_code == _HTTP_FORBIDDEN and forbidden_revoked:
            raise GitHubInstallationRevoked(
                "This GitHub App installation is suspended or lacks required permissions.",
                suspended=True,
            )
        if response.status_code != expected_status:
            # Never embed upstream response bodies or tokens in exception messages.
            raise GitHubApiError(f"GitHub API returned HTTP {response.status_code}.")
        try:
            parsed = json.loads(response.content)
        except ValueError:
            raise GitHubApiError("GitHub API returned invalid JSON.") from None
        if not isinstance(parsed, dict):
            raise GitHubApiError("GitHub API returned a non-object JSON payload.")
        return parsed


def build_github_app_client(settings: Settings, resolver: AddressResolver) -> HttpGitHubAppClient:
    """Build an `HttpGitHubAppClient` from typed `Settings`, or raise `GitHubAppNotConfigured`."""
    app_id = settings.github_app_id
    private_key = settings.github_app_private_key
    if app_id is None or private_key is None:
        raise GitHubAppNotConfigured("GitHub App integration is not configured on this server.")
    http = build_github_api_http_client(resolver, user_agent=settings.scanner_user_agent)
    return HttpGitHubAppClient(
        app_id=app_id,
        private_key_pem=private_key,
        http=http,
    )


def _parse_iso_utc(raw: str) -> datetime | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(UTC)


def _parse_repository(item: object) -> GitHubRepository | None:
    if not isinstance(item, dict):
        return None
    repo_id = item.get("id")
    full_name = item.get("full_name")
    default_branch = item.get("default_branch") or "main"
    private = item.get("private")
    archived = item.get("archived", False)
    if (
        not isinstance(repo_id, int)
        or isinstance(repo_id, bool)
        or repo_id <= 0
        or not isinstance(full_name, str)
        or not full_name.strip()
        or not isinstance(default_branch, str)
        or not default_branch.strip()
        or not isinstance(private, bool)
        or not isinstance(archived, bool)
    ):
        return None
    return GitHubRepository(
        repo_id=repo_id,
        full_name=full_name.strip(),
        default_branch=default_branch.strip()[:200],
        private=private,
        archived=archived,
    )
