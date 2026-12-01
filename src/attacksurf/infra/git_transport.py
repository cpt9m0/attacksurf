"""Streaming smart-HTTP transport for repository fetching (ADR 0017).

Separate from `SafeHttpClient`, which stays GET/HEAD-only with a 1 MiB body cap.
Every connection resolves through the guarded resolver, pins a validated public IP
while keeping Host/SNI verification, refuses redirects, enforces identity encoding
and smart-HTTP content types, and bounds both per-request and cumulative bytes and time.
"""

import ssl
import time
from collections.abc import Callable, Iterator, Mapping
from urllib.parse import urlsplit

import httpcore
import httpx

from attacksurf.domain.git_fetch import (
    DEFAULT_REPO_FETCH_TIMEOUT_SECONDS,
    DEFAULT_REPO_MAX_BODY_BYTES,
    GIT_AUTH_ALLOWED_HOST,
    GIT_REF_ADVERTISEMENT_MAX_BYTES,
    GIT_STALL_TIMEOUT_SECONDS,
    GIT_UPLOAD_PACK_ADVERTISEMENT_CT,
    GIT_UPLOAD_PACK_RESULT_CT,
    GitFetchError,
    GitFetchTransientError,
    GitRepoTarget,
    GitResponseStream,
)
from attacksurf.domain.net import DnsError
from attacksurf.domain.scope import ScopePolicyError
from attacksurf.infra.http import (
    AddressResolver,
    PinnedBackend,
    connection_address,
    encoded_host,
    request_target,
)

# Request bodies for smart HTTP (ls-refs or single-want fetch) are a few hundred bytes.
_MAX_REQUEST_BODY_BYTES = 1024 * 1024
_FORBIDDEN_REQUEST_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "accept-encoding",
        "authorization",
        "proxy-authorization",
        "cookie",
    }
)
_HTTP_NOT_FOUND_STATUSES = frozenset({401, 403, 404})
_HTTP_REDIRECT_MIN = 300
_HTTP_REDIRECT_MAX = 400
_HTTP_SERVER_ERROR_MIN = 500
_HTTP_RATE_LIMITED = 429
_HTTP_OK = 200

PoolFactory = Callable[[str, str, ssl.SSLContext], httpcore.ConnectionPool]


def _default_pool_factory(host: str, address: str, tls: ssl.SSLContext) -> httpcore.ConnectionPool:
    del host
    return httpcore.ConnectionPool(
        ssl_context=tls,
        max_connections=1,
        max_keepalive_connections=0,
        http1=True,
        http2=False,
        network_backend=PinnedBackend(address, tls),
    )


class PinnedGitTransport:
    """Implements `domain.git_fetch.GitTransport` on pinned public addresses (ADR 0017)."""

    def __init__(
        self,
        target: GitRepoTarget,
        resolver: AddressResolver,
        *,
        authorization: str | None = None,
        max_body_bytes: int = DEFAULT_REPO_MAX_BODY_BYTES,
        max_ref_advertisement_bytes: int = GIT_REF_ADVERTISEMENT_MAX_BYTES,
        total_timeout_seconds: float = DEFAULT_REPO_FETCH_TIMEOUT_SECONDS,
        stall_timeout_seconds: float = GIT_STALL_TIMEOUT_SECONDS,
        user_agent: str | None = None,
        tls: ssl.SSLContext | None = None,
        clock: Callable[[], float] = time.monotonic,
        pool_factory: PoolFactory | None = None,
    ) -> None:
        if authorization is not None and target.host != GIT_AUTH_ALLOWED_HOST:
            raise ScopePolicyError(
                "Repository authorization headers are allowed for github.com only."
            )
        self._target = target
        self._resolver = resolver
        self._authorization = authorization
        self._max_body_bytes = max(1, max_body_bytes)
        self._max_ref_advertisement_bytes = max(1, max_ref_advertisement_bytes)
        self._total_timeout_seconds = max(0.001, float(total_timeout_seconds))
        self._stall_timeout_seconds = max(0.001, float(stall_timeout_seconds))
        self._user_agent = user_agent or "attacksurf"
        self._tls = tls or ssl.create_default_context()
        self._clock = clock
        self._pool_factory = pool_factory or _default_pool_factory
        self._deadline = self._clock() + self._total_timeout_seconds
        self._total_bytes_read = 0
        self._pool: httpcore.ConnectionPool | None = None
        self._pinned_to: tuple[str, str] | None = None
        self._closed = False

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        max_response_bytes: int,
    ) -> GitResponseStream:
        if self._closed:
            raise GitFetchError("The repository fetch transport was closed.")
        expected_content_type = self._authorize_request(method, url, body)
        req_cap = min(max(1, max_response_bytes), self._max_body_bytes)
        if method == "GET":
            req_cap = min(req_cap, self._max_ref_advertisement_bytes)
        remaining_time = self._remaining_seconds()
        if remaining_time <= 0:
            raise GitFetchError("The repository fetch timed out.")
        if self._total_bytes_read >= self._max_body_bytes:
            raise GitFetchError("Repository exceeded the maximum fetch size.")

        address = self._resolve_pinned_address()
        pool = self._pool_for(self._target.host, address)
        req_headers = self._build_headers(headers, body)
        parts = urlsplit(url)
        per_io_timeout = min(self._stall_timeout_seconds, remaining_time)
        request = httpx.Request(method, url, headers=req_headers, content=body or b"")
        core_request = httpcore.Request(
            method=method.encode("ascii"),
            url=httpcore.URL(
                scheme=b"https",
                host=encoded_host(self._target.host),
                port=None,
                target=request_target(parts),
            ),
            headers=request.headers.raw,
            content=body or b"",
            extensions={"timeout": {"connect": per_io_timeout, "read": per_io_timeout}},
        )
        try:
            core_response = pool.handle_request(core_request)
        except httpcore.TimeoutException:
            self._drop_pool()
            if self._remaining_seconds() <= 0:
                raise GitFetchError("The repository fetch timed out.") from None
            raise GitFetchTransientError("The repository fetch stalled.") from None
        except (httpcore.ConnectError, httpcore.NetworkError, httpcore.ProtocolError, OSError):
            self._drop_pool()
            raise GitFetchTransientError("Could not connect to the repository host.") from None

        try:
            content_type = self._validate_response(core_response, expected_content_type)
        except BaseException:
            core_response.close()
            self._drop_pool()
            raise

        resp_headers = {
            name.decode("latin-1").lower(): value.decode("latin-1")
            for name, value in core_response.headers
        }
        return _CappedGitResponseStream(
            core_response,
            content_type=content_type,
            headers=resp_headers,
            request_limit=req_cap,
            on_bytes=self._account_bytes,
            remaining_seconds=self._remaining_seconds,
            on_error=self._drop_pool,
            is_ref_advertisement=(req_cap <= self._max_ref_advertisement_bytes),
        )

    def close(self) -> None:
        self._closed = True
        self._drop_pool()

    def _authorize_request(self, method: str, url: str, body: bytes | None) -> str:
        if method == "GET" and url == self._target.info_refs_url and not body:
            return GIT_UPLOAD_PACK_ADVERTISEMENT_CT
        if method == "POST" and url == self._target.upload_pack_url and body is not None:
            if len(body) > _MAX_REQUEST_BODY_BYTES:
                raise ScopePolicyError("Git upload-pack request body is too large.")
            return GIT_UPLOAD_PACK_RESULT_CT
        raise ScopePolicyError("Request is outside the git smart-HTTP fetch policy.")

    def _resolve_pinned_address(self) -> str:
        try:
            addresses = self._resolver.resolve_name(self._target.host)
        except DnsError:
            raise GitFetchTransientError("Could not resolve the repository host.") from None
        return connection_address(addresses)

    def _build_headers(
        self, headers: Mapping[str, str] | None, body: bytes | None
    ) -> dict[str, str]:
        merged: dict[str, str] = {}
        if headers:
            for name, value in headers.items():
                if name.lower() in _FORBIDDEN_REQUEST_HEADERS:
                    continue
                merged[name] = value
        # ADR 0017: always request uncompressed identity encoding.
        merged["Accept-Encoding"] = "identity"
        if not any(k.lower() == "user-agent" for k in merged):
            merged["User-Agent"] = self._user_agent
        if self._authorization is not None and self._target.host == GIT_AUTH_ALLOWED_HOST:
            merged["Authorization"] = self._authorization
        if body is not None:
            merged["Content-Length"] = str(len(body))
        return merged

    def _validate_response(self, response: httpcore.Response, expected_content_type: str) -> str:
        status = response.status
        if _HTTP_REDIRECT_MIN <= status < _HTTP_REDIRECT_MAX:
            raise GitFetchError("Redirects are not allowed when fetching repositories.")
        if status >= _HTTP_SERVER_ERROR_MIN:
            raise GitFetchTransientError(f"Repository host returned HTTP {status}.")
        if status == _HTTP_RATE_LIMITED:
            raise GitFetchError("Repository host rate-limited the fetch.")
        if status in _HTTP_NOT_FOUND_STATUSES:
            raise GitFetchError("Repository could not be fetched (not found or private).")
        if status != _HTTP_OK:
            raise GitFetchError(f"Repository host returned HTTP {status}.")

        for name, _value in response.headers:
            if name.lower() == b"content-encoding":
                raise GitFetchError("Repository host sent an unsupported Content-Encoding.")

        raw_ct = _first_header(response.headers, b"content-type")
        media_type = (raw_ct or "").split(";", 1)[0].strip().lower()
        if media_type != expected_content_type:
            raise GitFetchError("Repository host did not respond with git smart HTTP.")
        return media_type

    def _account_bytes(self, count: int) -> None:
        self._total_bytes_read += count
        if self._total_bytes_read > self._max_body_bytes:
            raise GitFetchError("Repository exceeded the maximum fetch size.")

    def _remaining_seconds(self) -> float:
        return self._deadline - self._clock()

    def _pool_for(self, host: str, address: str) -> httpcore.ConnectionPool:
        if self._pool is not None and self._pinned_to == (host, address):
            return self._pool
        self._drop_pool()
        self._pool = self._pool_factory(host, address, self._tls)
        self._pinned_to = (host, address)
        return self._pool

    def _drop_pool(self) -> None:
        pool, self._pool = self._pool, None
        self._pinned_to = None
        if pool is not None:
            pool.close()


class _CappedGitResponseStream:
    """Exact-size buffered reader over an `httpcore.Response` with byte and deadline caps."""

    def __init__(
        self,
        response: httpcore.Response,
        *,
        content_type: str,
        headers: Mapping[str, str],
        request_limit: int,
        on_bytes: Callable[[int], None],
        remaining_seconds: Callable[[], float],
        on_error: Callable[[], None],
        is_ref_advertisement: bool,
    ) -> None:
        self._response = response
        self._iter: Iterator[bytes] = response.iter_stream()
        self._content_type = content_type
        self._headers = headers
        self._request_limit = request_limit
        self._request_bytes = 0
        self._on_bytes = on_bytes
        self._remaining_seconds = remaining_seconds
        self._on_error = on_error
        self._is_ref_advertisement = is_ref_advertisement
        self._buffer = bytearray()
        self._eof = False
        self._closed = False

    @property
    def status_code(self) -> int:
        return self._response.status

    @property
    def content_type(self) -> str | None:
        return self._content_type

    @property
    def headers(self) -> Mapping[str, str]:
        return self._headers

    def read(self, size: int = 65536) -> bytes:
        if self._closed or size == 0:
            return b""
        while not self._eof and (size < 0 or len(self._buffer) < size):
            chunk = self._next_chunk()
            if chunk is None:
                self._eof = True
                break
            if chunk:
                self._account_chunk(chunk)
                self._buffer.extend(chunk)
        if size < 0 or size >= len(self._buffer):
            out = bytes(self._buffer)
            self._buffer.clear()
            return out
        out = bytes(self._buffer[:size])
        del self._buffer[:size]
        return out

    def _next_chunk(self) -> bytes | None:
        self._check_deadline()
        try:
            chunk = next(self._iter)
        except StopIteration:
            return None
        except httpcore.TimeoutException:
            self._fail_and_close()
            if self._remaining_seconds() <= 0:
                raise GitFetchError("The repository fetch timed out.") from None
            raise GitFetchTransientError("The repository fetch stalled.") from None
        except (httpcore.NetworkError, httpcore.ProtocolError, OSError):
            self._fail_and_close()
            raise GitFetchTransientError(
                "The repository fetch connection was interrupted."
            ) from None
        self._check_deadline()
        return chunk

    def _check_deadline(self) -> None:
        if self._remaining_seconds() <= 0:
            self._fail_and_close()
            raise GitFetchError("The repository fetch timed out.")

    def _account_chunk(self, chunk: bytes) -> None:
        self._request_bytes += len(chunk)
        if self._request_bytes > self._request_limit:
            self._fail_and_close()
            if self._is_ref_advertisement:
                raise GitFetchError("Repository ref advertisement exceeded the size limit.")
            raise GitFetchError("Repository exceeded the maximum fetch size.")
        try:
            self._on_bytes(len(chunk))
        except BaseException:
            self._fail_and_close()
            raise

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._buffer.clear()
            self._response.close()

    def _fail_and_close(self) -> None:
        self.close()
        self._on_error()


def _first_header(headers: list[tuple[bytes, bytes]], name: bytes) -> str | None:
    for key, value in headers:
        if key.lower() == name:
            return value.decode("latin-1")
    return None
