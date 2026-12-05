"""Unit tests for the streaming OSV downloader (`infra/osv.py`, #93, ADR 0018)."""

import hashlib
import io
from collections.abc import Iterator

import httpcore
import pytest

from attacksurf.domain.osv import (
    OSV_ECOSYSTEMS,
    OSV_GRANT,
    OSV_HOST,
    OsvSyncError,
    osv_ecosystem_url,
)
from attacksurf.domain.scope import HttpPermission
from attacksurf.infra.osv import OsvHttpDownloader, osv_url_allowed


class _StubResolver:
    def __init__(self, addresses: tuple[str, ...]) -> None:
        self._addresses = addresses
        self.hosts: list[str] = []

    def resolve_name(self, host: str) -> tuple[str, ...]:
        self.hosts.append(host)
        return self._addresses


class _FakeCoreResponse:
    def __init__(
        self,
        *,
        status: int = 200,
        headers: list[tuple[bytes, bytes]] | None = None,
        chunks: list[bytes] | None = None,
    ) -> None:
        self.status = status
        self.headers = headers or []
        self._chunks = chunks or []
        self.closed = False

    def iter_stream(self) -> Iterator[bytes]:
        yield from self._chunks

    def close(self) -> None:
        self.closed = True


class _FakePool:
    def __init__(self, response: _FakeCoreResponse | Exception) -> None:
        self._response = response
        self.requests: list[httpcore.Request] = []
        self.closed = False

    def handle_request(self, request: httpcore.Request) -> _FakeCoreResponse:
        self.requests.append(request)
        if isinstance(self._response, Exception):
            raise self._response
        return self._response

    def close(self) -> None:
        self.closed = True


def test_osv_grant_and_ecosystem_urls_cover_all_eight_ecosystems() -> None:
    assert OSV_GRANT.http is HttpPermission.SERVICES
    assert OSV_GRANT.http_hosts == frozenset({OSV_HOST})
    assert set(OSV_ECOSYSTEMS) == {
        "PyPI",
        "npm",
        "Go",
        "Maven",
        "crates.io",
        "RubyGems",
        "Packagist",
        "NuGet",
    }
    for eco in OSV_ECOSYSTEMS:
        url = osv_ecosystem_url(eco)
        assert url == f"https://{OSV_HOST}/{eco}/all.zip"
        assert osv_url_allowed(url) is True

    with pytest.raises(OsvSyncError, match="Unsupported OSV ecosystem"):
        osv_ecosystem_url("Cargo")


@pytest.mark.parametrize(
    "bad_url",
    [
        f"http://{OSV_HOST}/PyPI/all.zip",
        f"https://{OSV_HOST}:8443/PyPI/all.zip",
        f"https://user:pass@{OSV_HOST}/PyPI/all.zip",
        f"https://{OSV_HOST}/PyPI/all.zip?x=1",
        f"https://{OSV_HOST}/PyPI/all.zip#frag",
        f"https://{OSV_HOST}/Pub/all.zip",
        f"https://{OSV_HOST}/../etc/passwd",
        "https://evil.example/PyPI/all.zip",
        "https://169.254.169.254/PyPI/all.zip",
        "not-a-url",
    ],
)
def test_osv_url_allowed_rejects_non_osv_or_malformed_urls(bad_url: str) -> None:
    assert osv_url_allowed(bad_url) is False


def test_downloader_streams_unparsed_bytes_and_computes_sha256(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"PK\x03\x04opaque-zip-bytes-1234567890"
    resp = _FakeCoreResponse(
        status=200,
        headers=[(b"content-type", b"application/zip")],
        chunks=[payload[:8], b"", payload[8:]],
    )
    pool = _FakePool(resp)
    monkeypatch.setattr(httpcore, "ConnectionPool", lambda **_kwargs: pool)

    resolver = _StubResolver(("34.120.177.193",))
    downloader = OsvHttpDownloader(resolver, user_agent="attacksurf/0.1.0")
    buf = io.BytesIO()
    size, digest = downloader.download_to(osv_ecosystem_url("PyPI"), buf, max_bytes=1024)

    assert size == len(payload)
    assert digest == hashlib.sha256(payload).hexdigest()
    assert buf.getvalue() == payload
    assert resolver.hosts == [OSV_HOST]
    assert resp.closed is True
    assert pool.closed is True
    req_headers = {k.lower(): v for k, v in pool.requests[0].headers}
    assert req_headers[b"accept-encoding"] == b"identity"
    assert req_headers[b"user-agent"] == b"attacksurf/0.1.0"


def test_downloader_blocks_private_resolved_ip() -> None:
    downloader = OsvHttpDownloader(_StubResolver(("127.0.0.1",)))

    with pytest.raises(OsvSyncError, match="scope validation"):
        downloader.download_to(osv_ecosystem_url("PyPI"), io.BytesIO(), max_bytes=1024)


@pytest.mark.parametrize(
    ("resp", "match"),
    [
        (_FakeCoreResponse(status=302, headers=[(b"location", b"https://evil.example/")]), "302"),
        (_FakeCoreResponse(status=404), "404"),
        (
            _FakeCoreResponse(
                status=200,
                headers=[(b"content-encoding", b"gzip")],
                chunks=[b"abc"],
            ),
            "encoding",
        ),
        (_FakeCoreResponse(status=200, chunks=[b"12345", b"67890"]), "size cap"),
        (_FakeCoreResponse(status=200, chunks=[]), "empty"),
    ],
    ids=["redirect", "404", "gzip-encoding", "exceeds-cap", "empty"],
)
def test_downloader_rejects_bad_responses(
    monkeypatch: pytest.MonkeyPatch, resp: _FakeCoreResponse, match: str
) -> None:
    pool = _FakePool(resp)
    monkeypatch.setattr(httpcore, "ConnectionPool", lambda **_kwargs: pool)
    downloader = OsvHttpDownloader(_StubResolver(("34.120.177.193",)))

    with pytest.raises(OsvSyncError, match=match):
        downloader.download_to(osv_ecosystem_url("npm"), io.BytesIO(), max_bytes=8)
    assert resp.closed is True
    assert pool.closed is True


def test_downloader_maps_timeouts_and_network_errors_and_closed_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        httpcore,
        "ConnectionPool",
        lambda **_kwargs: _FakePool(httpcore.ReadTimeout("slow")),
    )
    downloader = OsvHttpDownloader(_StubResolver(("34.120.177.193",)))
    with pytest.raises(OsvSyncError, match="timed out"):
        downloader.download_to(osv_ecosystem_url("Go"), io.BytesIO(), max_bytes=1024)

    monkeypatch.setattr(
        httpcore,
        "ConnectionPool",
        lambda **_kwargs: _FakePool(httpcore.ConnectError("reset")),
    )
    with pytest.raises(OsvSyncError, match="download failed"):
        downloader.download_to(osv_ecosystem_url("Go"), io.BytesIO(), max_bytes=1024)

    downloader.close()
    with pytest.raises(OsvSyncError, match="closed"):
        downloader.download_to(osv_ecosystem_url("Go"), io.BytesIO(), max_bytes=1024)
