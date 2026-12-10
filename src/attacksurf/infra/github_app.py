"""GitHub App API client over the SSRF-pinned SafeHttpClient (`api.github.com` services grant).

Signs short-lived RS256 App JWTs using PyJWT and talks strictly to `https://api.github.com`
with DNS public-address pinning and zero redirects (so Authorization headers never leave
`api.github.com`). Installation tokens are minted on demand and never persisted or logged.
"""

import json
import re
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

import jwt
from pydantic import SecretStr

from attacksurf.config import Settings
from attacksurf.domain.github_app import (
    GITHUB_API_BASE_URL,
    GITHUB_API_HOST,
    GITHUB_API_HOSTS,
    GITHUB_API_VERSION,
    GITHUB_OAUTH_HOST,
    GITHUB_OAUTH_TOKEN_URL,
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
    GitHubInstallationUnauthorized,
    GitHubRepository,
    InstallationToken,
    OAuthUserToken,
    validate_app_slug,
)
from attacksurf.domain.net import DnsError, HttpBody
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
_GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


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
    """Allow only HTTPS requests to `api.github.com` or exact GitHub OAuth token exchange."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if (
        parts.scheme != "https"
        or port not in {None, 443}
        or parts.username is not None
        or parts.password is not None
    ):
        return False
    if host == GITHUB_API_HOST:
        return True
    return (
        host == GITHUB_OAUTH_HOST
        and parts.path == "/login/oauth/access_token"
        and not parts.query
        and not parts.fragment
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
    """GitHub App API adapter over `GitHubApiHttpClient` (`https://api.github.com` + OAuth)."""

    def __init__(
        self,
        *,
        app_id: str,
        private_key_pem: SecretStr,
        http: GitHubApiHttpClient,
        client_id: str | None = None,
        client_secret: SecretStr | None = None,
    ) -> None:
        self._app_id = app_id
        self._private_key_pem = private_key_pem
        self._http = http
        self._client_id = client_id
        self._client_secret = client_secret

    def close(self) -> None:
        self._http.close()

    def exchange_oauth_code(self, code: str) -> OAuthUserToken:
        """Exchange a one-time OAuth callback `code` for an ephemeral GitHub user token."""
        if not self._client_id or self._client_secret is None:
            raise GitHubAppNotConfigured(
                "GitHub App OAuth credentials (GITHUB_APP_CLIENT_ID and GITHUB_APP_CLIENT_SECRET) "
                "are not configured on this server."
            )
        cleaned = code.strip()
        if not cleaned:
            raise GitHubInstallationUnauthorized("Missing GitHub authorization code.")
        payload = json.dumps(
            {
                "client_id": self._client_id,
                "client_secret": self._client_secret.get_secret_value(),
                "code": cleaned,
            }
        ).encode("utf-8")
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        try:
            response = self._http.post(
                GITHUB_OAUTH_TOKEN_URL,
                limit=MAX_GITHUB_API_BYTES,
                body=payload,
                headers=headers,
            )
        except (DnsError, ScopeError) as exc:
            raise GitHubApiError("GitHub OAuth token exchange could not be completed.") from exc
        if response.truncated:
            raise GitHubApiError("GitHub OAuth response exceeded the maximum size.")
        if response.status_code != _HTTP_OK:
            raise GitHubApiError(f"GitHub OAuth exchange returned HTTP {response.status_code}.")
        parsed = _parse_json_dict(response.content)
        if parsed is None:
            raise GitHubApiError("GitHub OAuth exchange returned invalid JSON.")
        if parsed.get("error"):
            raise GitHubInstallationUnauthorized(
                "GitHub rejected the authorization code. Start the connection again."
            )
        token = parsed.get("access_token")
        if not isinstance(token, str) or not token.strip():
            raise GitHubInstallationUnauthorized("GitHub did not issue a user authorization token.")
        return OAuthUserToken(token=token.strip())

    def user_has_installation(self, user_token: OAuthUserToken, installation_id: int) -> bool:
        """Return True iff the authenticated GitHub user has access to `installation_id`."""
        if installation_id <= 0:
            return False
        seen = 0
        for page in range(1, _MAX_REPO_PAGES + 1):
            url = f"{GITHUB_API_BASE_URL}/user/installations?per_page={_REPOS_PER_PAGE}&page={page}"
            data = self._request_json(
                "GET",
                url,
                auth_token=user_token.token,
                expected_status=_HTTP_OK,
            )
            raw_installations = data.get("installations")
            if not isinstance(raw_installations, list):
                raise GitHubApiError("GitHub returned an unexpected user installations list.")
            for item in raw_installations:
                if isinstance(item, dict) and item.get("id") == installation_id:
                    return True
            seen += len(raw_installations)
            total_count = data.get("total_count")
            if len(raw_installations) < _REPOS_PER_PAGE:
                break
            if isinstance(total_count, int) and seen >= total_count:
                break
        return False

    def user_is_installation_admin(
        self, user_token: OAuthUserToken, meta: GitHubInstallationMeta
    ) -> bool:
        """Require installation-wide authority before granting access to all installation repos.

        - Personal (`User`) installation: authenticated GitHub user must be the account owner.
        - Organization installation: authenticated user must have an active `admin` membership
          in that organization (`GET /user/memberships/orgs/{org}`).
        - Unknown account types fail closed.
        """
        if meta.account_type == "User":
            return self._user_owns_account(user_token, meta)
        if meta.account_type == "Organization":
            return self._user_is_org_admin(user_token, meta)
        return False

    def _user_owns_account(self, user_token: OAuthUserToken, meta: GitHubInstallationMeta) -> bool:
        data = self._request_json(
            "GET",
            f"{GITHUB_API_BASE_URL}/user",
            auth_token=user_token.token,
            expected_status=_HTTP_OK,
        )
        return _matches_account(data, meta)

    def _user_is_org_admin(self, user_token: OAuthUserToken, meta: GitHubInstallationMeta) -> bool:
        if not _GITHUB_LOGIN_RE.match(meta.account_login):
            return False
        org_segment = quote(meta.account_login, safe="")
        url = f"{GITHUB_API_BASE_URL}/user/memberships/orgs/{org_segment}"
        response = self._raw_request("GET", url, auth_token=user_token.token)
        if response.status_code == _HTTP_NOT_FOUND:
            return False
        if response.status_code == _HTTP_FORBIDDEN:
            if _is_rate_limited(response):
                raise GitHubApiError("GitHub API rate limit exceeded. Try again later.")
            return False
        if response.status_code != _HTTP_OK:
            raise GitHubApiError(f"GitHub API returned HTTP {response.status_code}.")
        data = _parse_json_dict(response.content)
        if data is None:
            raise GitHubApiError("GitHub API returned invalid JSON.")
        org_obj = data.get("organization")
        return (
            data.get("state") == "active"
            and data.get("role") == "admin"
            and isinstance(org_obj, dict)
            and _matches_account(org_obj, meta)
        )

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
        account_id_raw = account.get("id")
        account_id = (
            account_id_raw
            if isinstance(account_id_raw, int)
            and not isinstance(account_id_raw, bool)
            and account_id_raw > 0
            else None
        )
        suspended = data.get("suspended_at") is not None
        return GitHubInstallationMeta(
            installation_id=raw_id,
            account_login=login.strip()[:MAX_GITHUB_ACCOUNT_LENGTH],
            account_type=account_type.strip()[:MAX_GITHUB_ACCOUNT_TYPE_LENGTH],
            account_id=account_id,
            suspended=suspended,
        )

    def mint_installation_token(
        self,
        installation_id: int,
        *,
        repository_ids: Sequence[int] | None = None,
        permissions: Mapping[str, str] | None = None,
    ) -> InstallationToken:
        if installation_id <= 0:
            raise GitHubApiError("Invalid GitHub installation ID.")
        payload: dict[str, Any] = {}
        if repository_ids is not None:
            payload["repository_ids"] = list(repository_ids)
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

    def _raw_request(
        self,
        method: str,
        url: str,
        *,
        auth_token: str,
        body: bytes = b"",
    ) -> HttpBody:
        headers: dict[str, str] = {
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
        except (DnsError, ScopeError) as exc:
            raise GitHubApiError("GitHub API request could not be completed.") from exc
        if response.truncated:
            raise GitHubApiError("GitHub API response exceeded the maximum size.")
        return response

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
        response = self._raw_request(method, url, auth_token=auth_token, body=body)
        if response.status_code == _HTTP_NOT_FOUND and not_found_revoked:
            raise GitHubInstallationRevoked(
                "This GitHub App installation was uninstalled or is no longer accessible."
            )
        if response.status_code == _HTTP_FORBIDDEN and forbidden_revoked:
            if _is_rate_limited(response):
                raise GitHubApiError("GitHub API rate limit exceeded. Try again later.")
            if _is_suspended_response(response.content):
                raise GitHubInstallationRevoked(
                    "This GitHub App installation is suspended.",
                    suspended=True,
                )
            raise GitHubApiError("GitHub API returned HTTP 403.")
        if response.status_code != expected_status:
            # Never embed upstream response bodies or tokens in exception messages.
            raise GitHubApiError(f"GitHub API returned HTTP {response.status_code}.")
        parsed = _parse_json_dict(response.content)
        if parsed is None:
            raise GitHubApiError("GitHub API returned invalid JSON.")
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
        client_id=settings.github_app_client_id,
        client_secret=settings.github_app_client_secret,
    )


def _matches_account(account_obj: Mapping[str, Any], meta: GitHubInstallationMeta) -> bool:
    """Confirm a GitHub user/org payload matches the installation account login and optional ID."""
    login = account_obj.get("login")
    if not isinstance(login, str) or login.strip().lower() != meta.account_login.lower():
        return False
    if meta.account_id is None:
        return True
    account_id = account_obj.get("id")
    return (
        isinstance(account_id, int)
        and not isinstance(account_id, bool)
        and account_id == meta.account_id
    )


def _parse_json_dict(content: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(content)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_rate_limited(response: HttpBody) -> bool:
    """True when a 403 response indicates GitHub primary/secondary rate limiting, not suspension."""
    if response.headers.get("retry-after"):
        return True
    if response.headers.get("x-ratelimit-remaining") == "0":
        return True
    parsed = _parse_json_dict(response.content)
    message = parsed.get("message") if parsed is not None else None
    return isinstance(message, str) and "rate limit" in message.lower()


def _is_suspended_response(content: bytes) -> bool:
    """True only when GitHub's 403 payload explicitly states the installation is suspended."""
    parsed = _parse_json_dict(content)
    message = parsed.get("message") if parsed is not None else None
    return isinstance(message, str) and "suspended" in message.lower()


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
