"""Streaming, unparsed HTTPS downloader for OSV ecosystem snapshots (#93, ADR 0018).

OSV archives reach hundreds of MiB (exceeding `SafeHttpClient`'s 1 MiB cap), so this dedicated
streaming port resolves through the public-address guard, pins the dialed IP, locks requests to
the exact OSV host and `/<ecosystem>/all.zip` paths, forbids redirects and content encoding, and
streams raw bytes directly to disk while computing SHA-256 and enforcing a hard wire cap.
"""

import hashlib
import ssl
import time
from typing import IO
from urllib.parse import urlsplit

import httpcore
import httpx

from attacksurf.domain.osv import OSV_ECOSYSTEMS, OSV_HOST, OsvSyncError
from attacksurf.domain.scope import ScopeError, check_addresses, check_public_hostname
from attacksurf.infra import public_suffix
from attacksurf.infra.http import AddressResolver, _PinnedBackend, connection_address

_HTTP_OK = 200
_ALLOWED_PATHS = frozenset(f"/{eco}/all.zip" for eco in OSV_ECOSYSTEMS)
DEFAULT_CONNECT_TIMEOUT_SECONDS = 15.0
DEFAULT_READ_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_REQUEST_SECONDS = 300.0


def osv_url_allowed(url: str) -> bool:
    """True only for exact HTTPS `/<ecosystem>/all.zip` URLs on the OSV public bucket host."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    host = (parts.hostname or "").strip().lower().rstrip(".")
    return (
        parts.scheme == "https"
        and host == OSV_HOST
        and port in {None, 443}
        and parts.username is None
        and parts.password is None
        and not parts.query
        and not parts.fragment
        and parts.path in _ALLOWED_PATHS
    )


class _OsvPublicResolver:
    """Validate public hostname and resolved IP ranges on every OSV lookup (SSRF guard)."""

    def __init__(self, resolver: AddressResolver) -> None:
        self._resolver = resolver

    def resolve_name(self, host: str) -> tuple[str, ...]:
        cleaned = check_public_hostname(host, public_suffix.classify(host))
        return tuple(
            str(address) for address in check_addresses(self._resolver.resolve_name(cleaned))
        )


def _header(headers: list[tuple[bytes, bytes]], name: bytes) -> str | None:
    for key, value in headers:
        if key.lower() == name:
            return value.decode("latin-1")
    return None


class OsvHttpDownloader:
    """Pinned-IP, no-redirect, identity-only streaming downloader for OSV zip archives."""

    def __init__(
        self,
        resolver: AddressResolver,
        *,
        connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read_timeout_seconds: float = DEFAULT_READ_TIMEOUT_SECONDS,
        max_request_seconds: float = DEFAULT_MAX_REQUEST_SECONDS,
        tls: ssl.SSLContext | None = None,
        user_agent: str | None = None,
    ) -> None:
        self._resolver = _OsvPublicResolver(resolver)
        self._connect_timeout = connect_timeout_seconds
        self._read_timeout = read_timeout_seconds
        self._max_request_seconds = max_request_seconds
        self._tls = tls or ssl.create_default_context()
        self._user_agent = user_agent
        self._closed = False

    def download_to(self, url: str, dest: IO[bytes], *, max_bytes: int) -> tuple[int, str]:
        """Stream `url` into `dest`, returning `(size_bytes, sha256_hex)`.

        Refuses non-OSV URLs, redirects, non-identity content encoding, non-200 statuses,
        and bodies exceeding `max_bytes`. Never parses or decompresses the downloaded bytes.
        """
        if self._closed:
            raise OsvSyncError("OSV downloader is closed.")
        if max_bytes <= 0:
            raise OsvSyncError("Invalid OSV download byte cap.")
        if not osv_url_allowed(url):
            raise OsvSyncError("OSV download URL is not allowed.")

        parts = urlsplit(url)
        host = parts.hostname or OSV_HOST
        try:
            address = connection_address(self._resolver.resolve_name(host))
        except ScopeError as exc:
            raise OsvSyncError("OSV host resolution failed scope validation.") from exc

        headers: dict[str, str] = {"Accept-Encoding": "identity"}
        if self._user_agent:
            headers["User-Agent"] = self._user_agent
        req = httpx.Request("GET", url, headers=headers)
        core_req = httpcore.Request(
            method=b"GET",
            url=httpcore.URL(
                scheme=b"https",
                host=host.encode("ascii"),
                port=parts.port,
                target=httpx.URL(url).raw_path,
            ),
            headers=req.headers.raw,
            content=b"",
            extensions={
                "timeout": {
                    "connect": self._connect_timeout,
                    "read": self._read_timeout,
                }
            },
        )
        pool = httpcore.ConnectionPool(
            ssl_context=self._tls,
            max_connections=1,
            max_keepalive_connections=0,
            http1=True,
            http2=False,
            network_backend=_PinnedBackend(address, self._tls),
        )
        deadline = time.monotonic() + self._max_request_seconds
        try:
            response = pool.handle_request(core_req)
            try:
                return self._stream_response(response, dest, max_bytes=max_bytes, deadline=deadline)
            finally:
                response.close()
        except OsvSyncError:
            raise
        except httpcore.TimeoutException:
            raise OsvSyncError("OSV download timed out.") from None
        except (httpcore.NetworkError, httpcore.ProtocolError, OSError):
            raise OsvSyncError("OSV download failed.") from None
        finally:
            pool.close()

    def _stream_response(
        self,
        response: httpcore.Response,
        dest: IO[bytes],
        *,
        max_bytes: int,
        deadline: float,
    ) -> tuple[int, str]:
        if response.status != _HTTP_OK:
            raise OsvSyncError(f"OSV feed returned HTTP {response.status}.")
        encoding = (_header(response.headers, b"content-encoding") or "").strip().lower()
        if encoding not in {"", "identity"}:
            raise OsvSyncError("OSV feed returned unexpected content encoding.")
        digest = hashlib.sha256()
        total = 0
        for chunk in response.iter_stream():
            if time.monotonic() > deadline:
                raise OsvSyncError("OSV download timed out.")
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise OsvSyncError("OSV ecosystem archive exceeded the size cap.")
            dest.write(chunk)
            digest.update(chunk)
        if total == 0:
            raise OsvSyncError("OSV ecosystem archive was empty.")
        return total, digest.hexdigest()

    def close(self) -> None:
        self._closed = True


def build_osv_downloader(
    resolver: AddressResolver, *, user_agent: str | None = None
) -> OsvHttpDownloader:
    """Build the production OSV streaming downloader."""
    return OsvHttpDownloader(resolver, user_agent=user_agent)
