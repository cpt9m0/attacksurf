"""PinnedGitTransport and ScopeGuard.check_fetch tests (ADR 0017)."""

import ssl
from collections.abc import Iterator
from typing import Any

import httpcore
import pytest

from attacksurf.domain.assets import AssetType
from attacksurf.domain.git_fetch import (
    GIT_UPLOAD_PACK_ADVERTISEMENT_CT,
    GIT_UPLOAD_PACK_RESULT_CT,
    GitFetchError,
    GitFetchTransientError,
    GitRepoTarget,
)
from attacksurf.domain.net import DnsError
from attacksurf.domain.scanners import AssetRef
from attacksurf.domain.scope import PublicSuffix, ScopeError, ScopePolicyError
from attacksurf.infra.git_transport import PinnedGitTransport
from attacksurf.infra.http import MAX_BODY_BYTES
from attacksurf.infra.scope_guard import ScopeGuard, UnverifiedOwnership
from tests.unit.infra.test_scope_guard import StubDns, StubHttp


class _FakeCoreResponse:
    def __init__(
        self,
        status: int,
        headers: list[tuple[bytes, bytes]],
        chunks: list[bytes] | None = None,
        *,
        stream_error: BaseException | None = None,
    ) -> None:
        self.status = status
        self.headers = headers
        self._chunks = list(chunks or [])
        self._stream_error = stream_error
        self.closed = False

    def iter_stream(self) -> Iterator[bytes]:
        yield from self._chunks
        if self._stream_error is not None:
            raise self._stream_error

    def close(self) -> None:
        self.closed = True


class _FakePool:
    def __init__(self, responses: list[_FakeCoreResponse | BaseException]) -> None:
        self._responses = list(responses)
        self.requests: list[httpcore.Request] = []
        self.closed = False

    def handle_request(self, request: httpcore.Request) -> Any:
        self.requests.append(request)
        item = self._responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self) -> None:
        self.closed = True


def _make_transport(
    target: GitRepoTarget | None = None,
    *,
    dns_answers: dict[str, tuple[str, ...]] | None = None,
    responses: list[_FakeCoreResponse | BaseException] | None = None,
    authorization: str | None = None,
    max_body_bytes: int = 1024 * 1024,
    max_ref_advertisement_bytes: int = 8 * 1024 * 1024,
    total_timeout_seconds: float = 180.0,
    stall_timeout_seconds: float = 30.0,
    clock: Any = None,
) -> tuple[PinnedGitTransport, _FakePool, list[tuple[str, str]]]:
    repo = target or GitRepoTarget(host="github.com", path="acme/app")
    dns = StubDns(dns_answers or {repo.host: ("140.82.121.4",)})
    pool = _FakePool(responses or [])
    pinned_calls: list[tuple[str, str]] = []

    def pool_factory(host: str, address: str, tls: ssl.SSLContext) -> Any:
        del tls
        pinned_calls.append((host, address))
        return pool

    kwargs: dict[str, Any] = {
        "authorization": authorization,
        "max_body_bytes": max_body_bytes,
        "max_ref_advertisement_bytes": max_ref_advertisement_bytes,
        "total_timeout_seconds": total_timeout_seconds,
        "stall_timeout_seconds": stall_timeout_seconds,
        "pool_factory": pool_factory,
    }
    if clock is not None:
        kwargs["clock"] = clock
    transport = PinnedGitTransport(repo, dns, **kwargs)
    return transport, pool, pinned_calls


def test_transport_pins_public_address_and_sends_identity_encoding() -> None:
    resp = _FakeCoreResponse(
        200,
        [(b"Content-Type", GIT_UPLOAD_PACK_ADVERTISEMENT_CT.encode())],
        [b"001e# service=git-upload-pack\n0000"],
    )
    transport, pool, pinned = _make_transport(responses=[resp])

    stream = transport.request(
        "GET",
        "https://github.com/acme/app.git/info/refs?service=git-upload-pack",
        headers={"Accept-Encoding": "gzip", "Git-Protocol": "version=2"},
        max_response_bytes=1024,
    )
    body = stream.read(4) + stream.read(100)
    stream.close()
    transport.close()

    assert body == b"001e# service=git-upload-pack\n0000"
    assert pinned == [("github.com", "140.82.121.4")]
    assert len(pool.requests) == 1
    sent_headers = {k.lower(): v for k, v in pool.requests[0].headers}
    assert sent_headers[b"accept-encoding"] == b"identity"
    assert sent_headers[b"git-protocol"] == b"version=2"
    assert b"authorization" not in sent_headers
    assert resp.closed is True
    assert pool.closed is True


def test_transport_rejects_requests_outside_the_two_smart_http_endpoints() -> None:
    transport, pool, _ = _make_transport()

    bad_calls = [
        ("GET", "https://github.com/acme/app.git/HEAD", None),
        ("GET", "https://github.com/acme/app.git/objects/info/packs", None),
        ("GET", "https://github.com/other/repo.git/info/refs?service=git-upload-pack", None),
        ("POST", "https://github.com/acme/app.git/git-receive-pack", b"0000"),
        ("POST", "https://github.com/acme/app.git/info/refs?service=git-upload-pack", b"0000"),
        ("GET", "https://github.com/acme/app.git/git-upload-pack", None),
        ("HEAD", "https://github.com/acme/app.git/info/refs?service=git-upload-pack", None),
        ("GET", "https://evil.example/acme/app.git/info/refs?service=git-upload-pack", None),
    ]
    for method, url, body in bad_calls:
        with pytest.raises(ScopePolicyError):
            transport.request(method, url, body=body, max_response_bytes=1024)
    assert pool.requests == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_transport_rejects_any_redirect(status: int) -> None:
    resp = _FakeCoreResponse(
        status,
        [
            (b"Location", b"https://github.com/moved/app.git/info/refs?service=git-upload-pack"),
            (b"Content-Type", GIT_UPLOAD_PACK_ADVERTISEMENT_CT.encode()),
        ],
    )
    transport, _, _ = _make_transport(responses=[resp])

    with pytest.raises(GitFetchError, match="Redirect"):
        transport.request(
            "GET",
            "https://github.com/acme/app.git/info/refs?service=git-upload-pack",
            max_response_bytes=1024,
        )
    assert resp.closed is True


@pytest.mark.parametrize(
    "content_type",
    [
        b"text/plain",
        b"text/html; charset=utf-8",
        b"application/octet-stream",
        b"application/x-git-upload-pack-result",  # wrong type for GET info/refs
        b"",
    ],
)
def test_transport_rejects_non_smart_content_type_on_get(content_type: bytes) -> None:
    headers = [(b"Content-Type", content_type)] if content_type else []
    resp = _FakeCoreResponse(200, headers, [b"dumb refs"])
    transport, _, _ = _make_transport(responses=[resp])

    with pytest.raises(GitFetchError, match="smart HTTP"):
        transport.request(
            "GET",
            "https://github.com/acme/app.git/info/refs?service=git-upload-pack",
            max_response_bytes=1024,
        )
    assert resp.closed is True


def test_transport_rejects_non_smart_content_type_on_post() -> None:
    resp = _FakeCoreResponse(
        200, [(b"Content-Type", GIT_UPLOAD_PACK_ADVERTISEMENT_CT.encode())], [b"wrong"]
    )
    transport, _, _ = _make_transport(responses=[resp])

    with pytest.raises(GitFetchError, match="smart HTTP"):
        transport.request(
            "POST",
            "https://github.com/acme/app.git/git-upload-pack",
            body=b"0000",
            max_response_bytes=1024,
        )
    assert resp.closed is True


@pytest.mark.parametrize("encoding", [b"gzip", b"deflate", b"br", b"identity"])
def test_transport_fails_on_any_content_encoding_header(encoding: bytes) -> None:
    resp = _FakeCoreResponse(
        200,
        [
            (b"Content-Type", GIT_UPLOAD_PACK_ADVERTISEMENT_CT.encode()),
            (b"Content-Encoding", encoding),
        ],
        [b"body"],
    )
    transport, _, _ = _make_transport(responses=[resp])

    with pytest.raises(GitFetchError, match="Content-Encoding"):
        transport.request(
            "GET",
            "https://github.com/acme/app.git/info/refs?service=git-upload-pack",
            max_response_bytes=1024,
        )
    assert resp.closed is True


def test_transport_caps_ref_advertisement_and_cumulative_body_size() -> None:
    big_refs = _FakeCoreResponse(
        200,
        [(b"Content-Type", GIT_UPLOAD_PACK_ADVERTISEMENT_CT.encode())],
        [b"x" * 60, b"y" * 60],
    )
    transport, _, _ = _make_transport(
        responses=[big_refs],
        max_ref_advertisement_bytes=100,
        max_body_bytes=1000,
    )
    stream = transport.request(
        "GET",
        "https://github.com/acme/app.git/info/refs?service=git-upload-pack",
        max_response_bytes=500,
    )
    with pytest.raises(GitFetchError, match="ref advertisement"):
        stream.read(200)
    assert big_refs.closed is True

    # Cumulative body cap across GET + POST
    ok_refs = _FakeCoreResponse(
        200, [(b"Content-Type", GIT_UPLOAD_PACK_ADVERTISEMENT_CT.encode())], [b"a" * 40]
    )
    big_pack = _FakeCoreResponse(
        200, [(b"Content-Type", GIT_UPLOAD_PACK_RESULT_CT.encode())], [b"b" * 40, b"c" * 30]
    )
    transport2, _, _ = _make_transport(
        responses=[ok_refs, big_pack],
        max_body_bytes=100,
    )
    s1 = transport2.request(
        "GET",
        "https://github.com/acme/app.git/info/refs?service=git-upload-pack",
        max_response_bytes=100,
    )
    assert s1.read(100) == b"a" * 40
    s1.close()
    s2 = transport2.request(
        "POST",
        "https://github.com/acme/app.git/git-upload-pack",
        body=b"0000",
        max_response_bytes=200,
    )
    with pytest.raises(GitFetchError, match="maximum fetch size"):
        s2.read(200)
    assert big_pack.closed is True


def test_transport_handles_total_timeout_and_read_stall() -> None:
    now = [100.0]

    def clock() -> float:
        return now[0]

    stalled_resp = _FakeCoreResponse(
        200,
        [(b"Content-Type", GIT_UPLOAD_PACK_RESULT_CT.encode())],
        [b"PACK"],
        stream_error=httpcore.ReadTimeout("stalled"),
    )
    transport, pool, _ = _make_transport(
        responses=[stalled_resp],
        total_timeout_seconds=180.0,
        stall_timeout_seconds=30.0,
        clock=clock,
    )
    stream = transport.request(
        "POST",
        "https://github.com/acme/app.git/git-upload-pack",
        body=b"0000",
        max_response_bytes=1024,
    )
    assert stream.read(4) == b"PACK"
    with pytest.raises(GitFetchTransientError, match="stalled"):
        stream.read(10)
    assert stalled_resp.closed is True
    assert pool.closed is True

    # Total fetch deadline exceeded -> non-retryable timeout error
    slow_resp = _FakeCoreResponse(
        200,
        [(b"Content-Type", GIT_UPLOAD_PACK_RESULT_CT.encode())],
        [b"PACK", b"more"],
    )
    transport2, _, _ = _make_transport(
        responses=[slow_resp],
        total_timeout_seconds=10.0,
        clock=clock,
    )
    s2 = transport2.request(
        "POST",
        "https://github.com/acme/app.git/git-upload-pack",
        body=b"0000",
        max_response_bytes=1024,
    )
    assert s2.read(4) == b"PACK"
    now[0] += 15.0
    with pytest.raises(GitFetchError, match="timed out"):
        s2.read(4)
    assert slow_resp.closed is True


def test_transport_maps_http_and_dns_errors() -> None:
    for status, exc_cls in (
        (502, GitFetchTransientError),
        (503, GitFetchTransientError),
        (429, GitFetchError),
        (404, GitFetchError),
        (401, GitFetchError),
        (403, GitFetchError),
        (418, GitFetchError),
    ):
        resp = _FakeCoreResponse(status, [(b"Content-Type", b"text/plain")])
        transport, _, _ = _make_transport(responses=[resp])
        with pytest.raises(exc_cls):
            transport.request(
                "GET",
                "https://github.com/acme/app.git/info/refs?service=git-upload-pack",
                max_response_bytes=1024,
            )

    class FailingDns(StubDns):
        def resolve_name(self, host: str) -> tuple[str, ...]:
            raise DnsError("boom")

    transport = PinnedGitTransport(GitRepoTarget("github.com", "acme/app"), FailingDns())
    with pytest.raises(GitFetchTransientError, match="resolve"):
        transport.request(
            "GET",
            "https://github.com/acme/app.git/info/refs?service=git-upload-pack",
            max_response_bytes=1024,
        )


def test_transport_injects_authorization_header_for_github_only() -> None:
    resp = _FakeCoreResponse(
        200, [(b"Content-Type", GIT_UPLOAD_PACK_ADVERTISEMENT_CT.encode())], [b"0000"]
    )
    transport, pool, _ = _make_transport(
        target=GitRepoTarget("github.com", "acme/private"),
        responses=[resp],
        authorization="Basic dG9rZW4=",
    )
    stream = transport.request(
        "GET",
        "https://github.com/acme/private.git/info/refs?service=git-upload-pack",
        headers={"Authorization": "Basic attacker"},
        max_response_bytes=1024,
    )
    stream.close()
    sent_headers = {k.lower(): v for k, v in pool.requests[0].headers}
    assert sent_headers[b"authorization"] == b"Basic dG9rZW4="

    # Refused for gitlab.com
    with pytest.raises(ScopePolicyError, match=r"github\.com only"):
        PinnedGitTransport(
            GitRepoTarget("gitlab.com", "group/app"),
            StubDns(),
            authorization="Basic dG9rZW4=",
        )


def _guard(dns: StubDns | None = None) -> ScopeGuard:
    return ScopeGuard(
        dns=dns or StubDns({"github.com": ("140.82.121.4",), "gitlab.com": ("172.65.251.78",)}),
        http=StubHttp(),
        ownership=UnverifiedOwnership(),
        classify=lambda host: (
            PublicSuffix.ROOT if host in {"github.com", "gitlab.com"} else PublicSuffix.SUBDOMAIN
        ),
    )


def test_scope_guard_check_fetch_allows_github_and_gitlab_exact_match() -> None:
    guard = _guard()

    gh = guard.check_fetch(AssetRef(type=AssetType.REPO, value="github.com/acme/app"))
    gl = guard.check_fetch(AssetRef(type=AssetType.REPO, value="gitlab.com/group/sub/app"))

    assert gh.target == GitRepoTarget("github.com", "acme/app")
    assert gl.target == GitRepoTarget("gitlab.com", "group/sub/app")
    assert isinstance(gh.transport, PinnedGitTransport)
    gh.transport.close()
    gl.transport.close()


@pytest.mark.parametrize(
    "value",
    [
        "evil.github.com/acme/app",
        "api.github.com/acme/app",
        "sub.gitlab.com/acme/app",
        "bitbucket.org/acme/app",
        "internal.corp/acme/app",
        "upload/my-archive",
        "github.com/acme/../other",
    ],
)
def test_scope_guard_check_fetch_rejects_disallowed_hosts_and_uploads(value: str) -> None:
    guard = _guard()

    with pytest.raises(ScopeError):
        guard.check_fetch(AssetRef.model_construct(type=AssetType.REPO, value=value))


def test_scope_guard_check_fetch_rejects_non_repo_asset_and_non_github_auth() -> None:
    guard = _guard()

    with pytest.raises(ScopePolicyError, match="repo"):
        guard.check_fetch(AssetRef(type=AssetType.DOMAIN, value="github.com"))
    with pytest.raises(ScopePolicyError, match=r"github\.com only"):
        guard.check_fetch(
            AssetRef(type=AssetType.REPO, value="gitlab.com/group/app"),
            authorization="Basic dG9rZW4=",
        )
    # github.com allows injectable authorization seam (#91)
    grant = guard.check_fetch(
        AssetRef(type=AssetType.REPO, value="github.com/acme/app"),
        authorization="Basic dG9rZW4=",
    )
    grant.transport.close()


@pytest.mark.parametrize(
    "bad_ips",
    [
        ("127.0.0.1",),
        ("10.0.0.1",),
        ("169.254.169.254",),
        ("100.64.0.1",),
        ("::1",),
        ("::ffff:127.0.0.1",),
        ("140.82.121.4", "10.0.0.1"),
    ],
)
def test_scope_guard_check_fetch_blocks_private_dns_answers(bad_ips: tuple[str, ...]) -> None:
    guard = _guard(StubDns({"github.com": bad_ips}))
    grant = guard.check_fetch(AssetRef(type=AssetType.REPO, value="github.com/acme/app"))
    try:
        with pytest.raises(ScopeError, match="private"):
            grant.transport.request(
                "GET",
                grant.target.info_refs_url,
                max_response_bytes=1024,
            )
    finally:
        grant.transport.close()


def test_safe_http_client_keeps_one_mib_cap() -> None:
    # ADR 0017: ctx.runtime.http stays GET/HEAD-only with its 1 MiB cap.
    assert MAX_BODY_BYTES == 1024 * 1024
