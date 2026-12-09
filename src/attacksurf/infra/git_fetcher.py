"""Dulwich smart-HTTP fetcher over the guarded `GitTransport` port (ADR 0017).

This is the only module in the codebase permitted to import `dulwich` (enforced by
import-linter). It never calls `get_transport_and_path`, never parses or unpacks pack
objects, never follows submodules or LFS pointers, and never falls back to dumb HTTP.
"""

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any, cast

from dulwich.client import (
    AbstractHttpGitClient,
    HTTPProxyUnauthorized,
    HTTPUnauthorized,
)
from dulwich.errors import GitProtocolError, HangupException, NotGitRepository
from dulwich.protocol import CAPABILITY_PACKFILE_URIS, ZERO_SHA

from attacksurf.domain.git_fetch import (
    DEFAULT_REPO_MAX_BODY_BYTES,
    GIT_REF_ADVERTISEMENT_MAX_BYTES,
    FetchGrant,
    GitFetchError,
    GitFetchResult,
    GitFetchTransientError,
    GitResponseStream,
    GitTransport,
    is_valid_commit_sha,
)
from attacksurf.domain.scope import ScopeError, ScopePolicyError

# Smart-HTTP request bodies (`ls-refs` or single-want `fetch`) are tiny; cap buffering.
_MAX_UPLOAD_PACK_REQUEST_BYTES = 1024 * 1024


class _StreamResponseAdapter:
    """Minimal response facade `AbstractHttpGitClient` reads from `_http_request`."""

    def __init__(self, stream: GitResponseStream) -> None:
        self._stream = stream

    @property
    def content_type(self) -> str | None:
        return self._stream.content_type

    @property
    def redirect_location(self) -> str | None:
        # Redirects are always refused by `GitTransport`, so dulwich never sees one.
        return None

    def close(self) -> None:
        self._stream.close()


class _EmptyGraphWalker:
    """Stateless walker: fetches always start from an empty local object store."""

    def __init__(self) -> None:
        self.shallow: set[bytes] = set()

    def ack(self, sha: bytes) -> None:
        del sha

    def nak(self) -> None:
        return None

    def next(self) -> bytes | None:
        return None

    __next__ = next


class _GuardedHttpGitClient(AbstractHttpGitClient):
    """`AbstractHttpGitClient` subclass backed exclusively by our `GitTransport` port."""

    def __init__(
        self,
        base_url: str,
        transport: GitTransport,
        *,
        max_body_bytes: int = DEFAULT_REPO_MAX_BODY_BYTES,
        max_ref_advertisement_bytes: int = GIT_REF_ADVERTISEMENT_MAX_BYTES,
    ) -> None:
        super().__init__(
            base_url=base_url,
            dumb=False,
            thin_packs=False,
            include_tags=False,
        )
        # Never ask the server to offload packfile chunks to external CDN URIs.
        self._fetch_capabilities.discard(CAPABILITY_PACKFILE_URIS)
        self._transport = transport
        self._max_body_bytes = max_body_bytes
        self._max_ref_advertisement_bytes = max_ref_advertisement_bytes
        self.peeled_refs: dict[bytes, bytes] = {}

    def _discover_references(
        self,
        service: bytes,
        base_url: str,
        protocol_version: int | None = None,
        ref_prefix: Any = None,
    ) -> Any:
        refs, caps, resolved_url, symrefs, peeled = super()._discover_references(
            service,
            base_url,
            protocol_version=protocol_version,
            ref_prefix=ref_prefix,
        )
        # Preserve peeled targets (v2 `peeled:<oid>` / v1 `^{}`) so annotated tags record
        # their underlying commit SHA rather than the tag object SHA.
        self.peeled_refs = {bytes(k): bytes(v) for k, v in peeled.items()}
        return refs, caps, resolved_url, symrefs, peeled

    def _http_request(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | Iterator[bytes] | None = None,
        raise_for_status: bool = True,
    ) -> tuple[Any, Callable[[int], bytes]]:
        del raise_for_status  # the transport always fails on non-200 / 3xx responses
        if data is None:
            method = "GET"
            body: bytes | None = None
            max_response_bytes = self._max_ref_advertisement_bytes
        else:
            method = "POST"
            body = _collect_request_body(data)
            # Protocol v2 ref discovery uses POST git-upload-pack with `command=ls-refs`, which
            # dulwich holds in memory: cap it at the same 8 MiB ref-advertisement limit.
            if _is_ls_refs_request(body):
                max_response_bytes = self._max_ref_advertisement_bytes
            else:
                max_response_bytes = self._max_body_bytes

        stream = self._transport.request(
            method,
            url,
            headers=headers,
            body=body,
            max_response_bytes=max_response_bytes,
        )
        # Reject dumb-HTTP fallback defensively even when a test supplies a fake transport.
        media_type = (stream.content_type or "").split(";", 1)[0].strip().lower()
        if not media_type.startswith("application/x-git-upload-pack-"):
            stream.close()
            raise GitFetchError("Repository host did not respond with git smart HTTP.")
        return _StreamResponseAdapter(stream), stream.read

    def send_pack(self, *args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise ScopePolicyError("Pushing to repositories is not permitted.")


class DulwichGitFetcher:
    """Implements `domain.git_fetch.RepoFetcher` using `_GuardedHttpGitClient`."""

    def __init__(
        self,
        *,
        max_body_bytes: int = DEFAULT_REPO_MAX_BODY_BYTES,
        max_ref_advertisement_bytes: int = GIT_REF_ADVERTISEMENT_MAX_BYTES,
    ) -> None:
        self._max_body_bytes = max_body_bytes
        self._max_ref_advertisement_bytes = max_ref_advertisement_bytes

    def fetch(
        self,
        grant: FetchGrant,
        *,
        ref: str | None,
        depth: int,
        write_pack: Callable[[bytes], int],
    ) -> GitFetchResult:
        if depth < 1:
            raise ValueError("Repository history depth must be at least 1.")
        client = _GuardedHttpGitClient(
            grant.target.base_url,
            grant.transport,
            max_body_bytes=self._max_body_bytes,
            max_ref_advertisement_bytes=self._max_ref_advertisement_bytes,
        )
        target_ref_bytes = b"HEAD" if ref is None else ref.encode("ascii")
        selection: tuple[str, datetime] | None = None
        pack_bytes = 0

        def determine_wants(refs: dict[bytes, bytes], depth: int | None = None) -> list[bytes]:
            del depth
            nonlocal selection
            raw_sha = refs.get(target_ref_bytes)
            if raw_sha is None or raw_sha == ZERO_SHA:
                if ref is None:
                    raise GitFetchError("The repository has no default branch commit to fetch.")
                raise GitFetchError("The requested ref was not advertised by the repository.")
            # Annotated tags advertise the tag object OID in `refs` and the commit OID in
            # `peeled_refs`; validate both, request the advertised ref OID, and record the
            # peeled commit SHA.
            commit_bytes = client.peeled_refs.get(target_ref_bytes, raw_sha)
            for candidate in (raw_sha, commit_bytes):
                if candidate == ZERO_SHA:
                    raise GitFetchError("The repository advertised an invalid commit SHA.")
                try:
                    decoded = candidate.decode("ascii").lower()
                except UnicodeDecodeError:
                    raise GitFetchError(
                        "The repository advertised an invalid commit SHA."
                    ) from None
                if not is_valid_commit_sha(decoded):
                    raise GitFetchError("The repository advertised an invalid commit SHA.")
            # Order proof checks by the ref advertisement, before transferring the pack.
            selection = commit_bytes.decode("ascii").lower(), datetime.now(UTC)
            return [raw_sha]

        def on_pack_data(chunk: bytes) -> int:
            nonlocal pack_bytes
            if not chunk:
                return 0
            pack_bytes += len(chunk)
            return write_pack(chunk)

        try:
            prefixes = (
                [target_ref_bytes] if ref is None or ref == "HEAD" else [b"HEAD", target_ref_bytes]
            )
            result = client.fetch_pack(
                "",
                determine_wants=cast(Any, determine_wants),
                graph_walker=cast(Any, _EmptyGraphWalker()),
                pack_data=on_pack_data,
                depth=depth,
                ref_prefix=prefixes,
            )
        except (GitFetchError, GitFetchTransientError, ScopeError, ScopePolicyError):
            raise
        except (HTTPUnauthorized, HTTPProxyUnauthorized):
            raise GitFetchError("Repository could not be fetched (not found or private).") from None
        except NotGitRepository:
            raise GitFetchError("Repository could not be fetched (not a git repository).") from None
        except HangupException:
            raise GitFetchTransientError(
                "The repository host closed the connection unexpectedly."
            ) from None
        except (GitProtocolError, ValueError):
            raise GitFetchError(
                "The repository host returned an invalid git protocol response."
            ) from None

        if selection is None:
            raise GitFetchError("The requested ref was not advertised by the repository.")
        if pack_bytes == 0:
            raise GitFetchError("The repository host returned an empty pack.")

        resolved_ref = _resolve_ref_name(ref, result.symrefs)
        is_default_branch = (ref is None or ref == "HEAD") or (
            result.symrefs.get(b"HEAD") == target_ref_bytes
        )
        selected_sha, observed_at = selection
        return GitFetchResult(
            commit_sha=selected_sha,
            resolved_ref=resolved_ref,
            observed_at=observed_at,
            is_default_branch=is_default_branch,
        )


def _collect_request_body(data: bytes | Iterator[bytes]) -> bytes:
    if isinstance(data, bytes):
        if len(data) > _MAX_UPLOAD_PACK_REQUEST_BYTES:
            raise ScopePolicyError("Git upload-pack request body is too large.")
        return data
    buf = bytearray()
    for chunk in data:
        buf.extend(chunk)
        if len(buf) > _MAX_UPLOAD_PACK_REQUEST_BYTES:
            raise ScopePolicyError("Git upload-pack request body is too large.")
    return bytes(buf)


def _is_ls_refs_request(body: bytes) -> bool:
    return body.startswith(b"0014command=ls-refs\n")


def _resolve_ref_name(requested_ref: str | None, symrefs: dict[bytes, bytes]) -> str:
    if requested_ref is not None:
        return requested_ref
    raw_target = symrefs.get(b"HEAD")
    if raw_target:
        try:
            decoded = raw_target.decode("ascii")
        except UnicodeDecodeError:
            return "HEAD"
        if decoded.startswith("refs/"):
            return decoded
    return "HEAD"
