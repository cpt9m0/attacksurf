"""Unit tests for the GitHub App infra client: RS256 JWT, SSRF guard, and fixture replay."""

import json
from collections.abc import Mapping
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr

from attacksurf.domain.github_app import (
    GITHUB_API_HOSTS,
    JWT_CLOCK_SKEW_SECONDS,
    JWT_TTL_SECONDS,
    GitHubApiError,
    GitHubAppNotConfigured,
    GitHubInstallationMeta,
    GitHubInstallationRevoked,
    GitHubInstallationUnauthorized,
)
from attacksurf.domain.net import DnsError, HttpBody
from attacksurf.domain.scope import HttpPermission, ScopeError, ScopePolicyError
from attacksurf.infra.github_app import (
    GITHUB_API_GRANT,
    HttpGitHubAppClient,
    build_github_api_http_client,
    build_github_app_client,
    sign_app_jwt,
)
from attacksurf.infra.http import SafeHttpClient
from tests.helpers import make_settings

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "github_app"


@pytest.fixture(scope="module")
def rsa_keypair() -> tuple[str, str]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = (
        private.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    return private_pem, public_pem


class _StaticResolver:
    def __init__(self, mapping: dict[str, tuple[str, ...]]) -> None:
        self._mapping = mapping

    def resolve_name(self, host: str) -> tuple[str, ...]:
        return self._mapping.get(host, ())


class _FixtureHttp:
    """Replays recorded responses by (method, url) without touching the network."""

    def __init__(self, routes: dict[tuple[str, str], HttpBody]) -> None:
        self.routes = routes
        self.requests: list[tuple[str, str, bytes, dict[str, str]]] = []
        self.closed = False

    def get(self, url: str, *, limit: int, headers: Mapping[str, str] | None = None) -> HttpBody:
        del limit
        hdrs = dict(headers or {})
        self.requests.append(("GET", url, b"", hdrs))
        return self.routes[("GET", url)]

    def post(
        self,
        url: str,
        *,
        limit: int,
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
    ) -> HttpBody:
        del limit
        hdrs = dict(headers or {})
        self.requests.append(("POST", url, body, hdrs))
        return self.routes[("POST", url)]

    def close(self) -> None:
        self.closed = True


def _load_fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def test_github_api_grant_declares_services_only_for_api_github_com() -> None:
    assert GITHUB_API_GRANT.http is HttpPermission.SERVICES
    assert GITHUB_API_GRANT.http_hosts == GITHUB_API_HOSTS
    assert GITHUB_API_GRANT.dns_lookups >= 1


def test_sign_app_jwt_uses_rs256_and_bounded_claims(rsa_keypair: tuple[str, str]) -> None:
    private_pem, public_pem = rsa_keypair
    now = 1_700_000_000

    token = sign_app_jwt("987654", private_pem, now=now)
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(
        token,
        public_pem,
        algorithms=["RS256"],
        options={"verify_exp": False},
    )

    assert header["alg"] == "RS256"
    assert claims["iss"] == "987654"
    assert claims["iat"] == now - JWT_CLOCK_SKEW_SECONDS
    assert claims["exp"] == now + JWT_TTL_SECONDS


def test_safe_http_client_refuses_post_unless_explicitly_enabled() -> None:
    resolver = _StaticResolver({"api.github.com": ("140.82.121.6",)})
    default_client = SafeHttpClient(resolver)
    with pytest.raises(ScopePolicyError, match="Unsupported HTTP method"):
        default_client.post("https://api.github.com/app", limit=1024)

    # Even if a base client allows POST, scanner runtimes via `with_redirect_policy` must not.
    post_client = SafeHttpClient(resolver, allow_post=True)
    scanner_clone = post_client.with_redirect_policy(
        resolver, redirect_allowed=lambda _url: True, max_redirects=1
    )
    with pytest.raises(ScopePolicyError, match="Unsupported HTTP method"):
        scanner_clone.post("https://api.github.com/app", limit=1024)


def test_github_api_http_client_blocks_other_hosts_http_and_private_ips() -> None:
    resolver = _StaticResolver({"api.github.com": ("127.0.0.1",)})
    client = build_github_api_http_client(resolver, user_agent="attacksurf/test")

    for forbidden_url in (
        "http://api.github.com/app",
        "https://evil.example/app",
        "https://sub.api.github.com/app",
        "https://api.github.com:8443/app",
        "https://user:pass@api.github.com/app",
        "https://github.com/other/path",
        "https://github.com/login/oauth/access_token?extra=1",
    ):
        with pytest.raises(ScopeError):
            client.get(forbidden_url, limit=1024)

    # Even exact https://api.github.com fails when DNS resolves to a private/loopback IP.
    with pytest.raises(ScopeError):
        client.get("https://api.github.com/app", limit=1024)
    client.close()


def test_build_github_app_client_requires_configuration(rsa_keypair: tuple[str, str]) -> None:
    private_pem, _ = rsa_keypair
    resolver = _StaticResolver({"api.github.com": ("140.82.121.6",)})

    with pytest.raises(GitHubAppNotConfigured):
        build_github_app_client(make_settings(), resolver)

    client = build_github_app_client(
        make_settings(github_app_id="987654", github_app_private_key=SecretStr(private_pem)),
        resolver,
    )
    client.close()


def test_http_client_replays_recorded_fixtures_for_app_installation_token_and_repos(
    rsa_keypair: tuple[str, str],
) -> None:
    private_pem, public_pem = rsa_keypair
    http = _FixtureHttp(
        {
            ("GET", "https://api.github.com/app"): HttpBody(200, _load_fixture("app.json")),
            ("GET", "https://api.github.com/app/installations/424242"): HttpBody(
                200, _load_fixture("installation.json")
            ),
            ("POST", "https://api.github.com/app/installations/424242/access_tokens"): HttpBody(
                201, _load_fixture("access_token.json")
            ),
            (
                "GET",
                "https://api.github.com/installation/repositories?per_page=100&page=1",
            ): HttpBody(200, _load_fixture("repositories_page1.json")),
        }
    )
    client = HttpGitHubAppClient(
        app_id="987654",
        private_key_pem=SecretStr(private_pem),
        http=http,
    )

    app_info = client.get_app()
    assert app_info.slug == "attacksurf-dev"
    assert app_info.app_id == 987654

    # Verify the Authorization header carried a valid RS256 App JWT.
    auth_header = http.requests[0][3]["Authorization"]
    assert auth_header.startswith("Bearer ")
    claims = jwt.decode(auth_header.removeprefix("Bearer "), public_pem, algorithms=["RS256"])
    assert claims["iss"] == "987654"

    inst = client.get_installation(424242)
    assert inst.installation_id == 424242
    assert inst.account_login == "acme-corp"
    assert inst.account_type == "Organization"
    assert inst.suspended is False

    token = client.mint_installation_token(
        424242, repositories=("payments-api",), permissions={"contents": "read"}
    )
    assert token.token == "fixture-ephemeral-installation-token-do-not-store"
    post_body = json.loads(http.requests[2][2].decode("utf-8"))
    assert post_body == {"repositories": ["payments-api"], "permissions": {"contents": "read"}}

    repos = client.list_installation_repositories(token)
    assert [r.full_name for r in repos] == [
        "acme-corp/payments-api",
        "acme-corp/marketing-site",
    ]
    assert repos[0].private is True
    assert http.requests[3][3]["Authorization"] == f"Bearer {token.token}"

    client.close()
    assert http.closed is True


def test_http_client_maps_404_and_403_to_revoked_and_sanitizes_other_errors(
    rsa_keypair: tuple[str, str],
) -> None:
    private_pem, _ = rsa_keypair
    http = _FixtureHttp(
        {
            ("GET", "https://api.github.com/app/installations/1"): HttpBody(
                404, b'{"message": "Not Found"}'
            ),
            ("POST", "https://api.github.com/app/installations/2/access_tokens"): HttpBody(
                403, b'{"message": "This installation has been suspended"}'
            ),
            ("POST", "https://api.github.com/app/installations/3/access_tokens"): HttpBody(
                403,
                b'{"message": "API rate limit exceeded"}',
                headers={"x-ratelimit-remaining": "0"},
            ),
            ("POST", "https://api.github.com/app/installations/4/access_tokens"): HttpBody(
                403,
                b'{"message": "You have exceeded a secondary rate limit"}',
                headers={"retry-after": "60"},
            ),
            ("POST", "https://api.github.com/app/installations/5/access_tokens"): HttpBody(
                403, b'{"message": "Resource not accessible by integration"}'
            ),
            ("GET", "https://api.github.com/app"): HttpBody(
                502, b"sensitive-upstream-body-sentinel"
            ),
        }
    )
    client = HttpGitHubAppClient(app_id="987654", private_key_pem=SecretStr(private_pem), http=http)

    with pytest.raises(GitHubInstallationRevoked) as not_found:
        client.get_installation(1)
    assert not_found.value.suspended is False

    # Explicit suspension 403 raises GitHubInstallationRevoked(suspended=True).
    with pytest.raises(GitHubInstallationRevoked) as suspended:
        client.mint_installation_token(2)
    assert suspended.value.suspended is True

    # Primary & secondary rate-limit 403s raise GitHubApiError, NEVER GitHubInstallationRevoked.
    with pytest.raises(GitHubApiError, match="rate limit"):
        client.mint_installation_token(3)
    with pytest.raises(GitHubApiError, match="rate limit"):
        client.mint_installation_token(4)
    # Generic 403 without suspension evidence stays a non-revoking GitHubApiError.
    with pytest.raises(GitHubApiError, match="HTTP 403"):
        client.mint_installation_token(5)

    with pytest.raises(GitHubApiError, match="HTTP 502") as api_err:
        client.get_app()
    assert "sensitive-upstream-body-sentinel" not in str(api_err.value)


def test_http_client_translates_dns_and_connect_errors_to_github_api_error(
    rsa_keypair: tuple[str, str],
) -> None:
    private_pem, _ = rsa_keypair

    class _FailingHttp:
        def get(
            self, url: str, *, limit: int, headers: Mapping[str, str] | None = None
        ) -> HttpBody:
            del url, limit, headers
            raise DnsError

        def post(
            self,
            url: str,
            *,
            limit: int,
            body: bytes = b"",
            headers: Mapping[str, str] | None = None,
        ) -> HttpBody:
            del url, limit, body, headers
            raise DnsError

        def close(self) -> None:
            pass

    client = HttpGitHubAppClient(
        app_id="987654",
        private_key_pem=SecretStr(private_pem),
        http=_FailingHttp(),
        client_id="Iv1.testclientid",
        client_secret=SecretStr("client-secret-value"),
    )
    with pytest.raises(GitHubApiError, match="GitHub API request could not be completed"):
        client.get_app()
    with pytest.raises(GitHubApiError, match="GitHub OAuth token exchange could not be completed"):
        client.exchange_oauth_code("oauth-code-123")


def test_http_client_oauth_exchange_and_user_installation_check(
    rsa_keypair: tuple[str, str],
) -> None:
    private_pem, _ = rsa_keypair
    http = _FixtureHttp(
        {
            ("POST", "https://github.com/login/oauth/access_token"): HttpBody(
                200, _load_fixture("oauth_token.json")
            ),
            (
                "GET",
                "https://api.github.com/user/installations?per_page=100&page=1",
            ): HttpBody(200, _load_fixture("user_installations.json")),
        }
    )
    client = HttpGitHubAppClient(
        app_id="987654",
        private_key_pem=SecretStr(private_pem),
        http=http,
        client_id="Iv1.testclientid",
        client_secret=SecretStr("client-secret-value"),
    )

    user_token = client.exchange_oauth_code("oauth-code-123")
    assert user_token.token == "fixture-ephemeral-user-oauth-token-do-not-store"
    assert client.user_has_installation(user_token, 424242) is True
    assert client.user_has_installation(user_token, 999999) is False

    # Rejected OAuth code raises GitHubInstallationUnauthorized.
    http.routes[("POST", "https://github.com/login/oauth/access_token")] = HttpBody(
        200, b'{"error": "bad_verification_code"}'
    )
    with pytest.raises(GitHubInstallationUnauthorized):
        client.exchange_oauth_code("expired-code")

    # Missing OAuth client credentials raises GitHubAppNotConfigured.
    no_oauth = HttpGitHubAppClient(
        app_id="987654", private_key_pem=SecretStr(private_pem), http=http
    )
    with pytest.raises(GitHubAppNotConfigured):
        no_oauth.exchange_oauth_code("oauth-code-123")


def test_http_client_user_is_installation_admin_enforces_installation_wide_authority(
    rsa_keypair: tuple[str, str],
) -> None:
    private_pem, _ = rsa_keypair
    http = _FixtureHttp(
        {
            ("POST", "https://github.com/login/oauth/access_token"): HttpBody(
                200, _load_fixture("oauth_token.json")
            ),
            ("GET", "https://api.github.com/user/memberships/orgs/acme-corp"): HttpBody(
                200, _load_fixture("org_membership_admin.json")
            ),
            ("GET", "https://api.github.com/user"): HttpBody(
                200, b'{"id": 2002, "login": "alice"}'
            ),
        }
    )
    client = HttpGitHubAppClient(
        app_id="987654",
        private_key_pem=SecretStr(private_pem),
        http=http,
        client_id="Iv1.testclientid",
        client_secret=SecretStr("client-secret-value"),
    )
    user_token = client.exchange_oauth_code("oauth-code-123")

    org_meta = GitHubInstallationMeta(
        installation_id=424242,
        account_login="acme-corp",
        account_type="Organization",
        account_id=1001,
    )
    # Active org admin -> allowed.
    assert client.user_is_installation_admin(user_token, org_meta) is True

    # Regular org member (not admin) -> refused.
    http.routes[("GET", "https://api.github.com/user/memberships/orgs/acme-corp")] = HttpBody(
        200,
        b'{"state":"active","role":"member","organization":{"login":"acme-corp","id":1001}}',
    )
    assert client.user_is_installation_admin(user_token, org_meta) is False

    # Pending org admin -> refused.
    http.routes[("GET", "https://api.github.com/user/memberships/orgs/acme-corp")] = HttpBody(
        200,
        b'{"state":"pending","role":"admin","organization":{"login":"acme-corp","id":1001}}',
    )
    assert client.user_is_installation_admin(user_token, org_meta) is False

    # Outside collaborator (404/403 from org membership endpoint) -> refused.
    http.routes[("GET", "https://api.github.com/user/memberships/orgs/acme-corp")] = HttpBody(
        404, b'{"message": "Not Found"}'
    )
    assert client.user_is_installation_admin(user_token, org_meta) is False
    http.routes[("GET", "https://api.github.com/user/memberships/orgs/acme-corp")] = HttpBody(
        403, b'{"message": "Resource not accessible by integration"}'
    )
    assert client.user_is_installation_admin(user_token, org_meta) is False

    # Rate-limited 403 -> raises GitHubApiError rather than silent False.
    http.routes[("GET", "https://api.github.com/user/memberships/orgs/acme-corp")] = HttpBody(
        403, b'{"message": "API rate limit exceeded"}', headers={"x-ratelimit-remaining": "0"}
    )
    with pytest.raises(GitHubApiError, match="rate limit"):
        client.user_is_installation_admin(user_token, org_meta)

    # Personal User installation: owner passes, collaborator on a single repo fails.
    alice_meta = GitHubInstallationMeta(
        installation_id=777, account_login="alice", account_type="User", account_id=2002
    )
    bob_meta = GitHubInstallationMeta(
        installation_id=778, account_login="bob", account_type="User", account_id=3003
    )
    assert client.user_is_installation_admin(user_token, alice_meta) is True
    assert client.user_is_installation_admin(user_token, bob_meta) is False

    # Unknown account type fails closed.
    unknown_meta = GitHubInstallationMeta(
        installation_id=779, account_login="bot", account_type="Enterprise"
    )
    assert client.user_is_installation_admin(user_token, unknown_meta) is False


def test_http_client_rejects_truncated_and_invalid_json_responses(
    rsa_keypair: tuple[str, str],
) -> None:
    private_pem, _ = rsa_keypair
    http = _FixtureHttp(
        {
            ("GET", "https://api.github.com/app"): HttpBody(200, b"{}", truncated=True),
            ("GET", "https://api.github.com/app/installations/9"): HttpBody(200, b"not-json"),
        }
    )
    client = HttpGitHubAppClient(app_id="987654", private_key_pem=SecretStr(private_pem), http=http)

    with pytest.raises(GitHubApiError, match="maximum size"):
        client.get_app()
    with pytest.raises(GitHubApiError, match="invalid JSON"):
        client.get_installation(9)
