"""Offline smart-HTTP dulwich fetcher tests replaying real captured fixtures (ADR 0017)."""

import ast
import io
from collections.abc import Mapping
from pathlib import Path

import pytest
from dulwich.object_format import SHA1
from dulwich.objects import Commit, Tree
from dulwich.pack import PackData

from attacksurf.domain.git_fetch import (
    GIT_UPLOAD_PACK_ADVERTISEMENT_CT,
    GIT_UPLOAD_PACK_RESULT_CT,
    FetchGrant,
    GitFetchError,
    GitRepoTarget,
)
from attacksurf.domain.scope import ScopePolicyError
from attacksurf.infra import git_fetcher
from attacksurf.infra.git_fetcher import DulwichGitFetcher, _GuardedHttpGitClient

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "git"
GITHUB_SHA = "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d"
SUBMODULE_SHA = "e77f3bb04bc00977d3d1977afcebfdbb8066dedf"
TAG_COMMIT_SHA = "b1894abb50d1747bea243c3632e0988cdae25b06"
TAG_OBJECT_SHA = "cc66ab106bbfc52615249f892f11912594d4b1b2"


class _MemoryStream:
    def __init__(
        self, data: bytes, *, content_type: str | None, max_bytes: int | None = None
    ) -> None:
        self._buf = io.BytesIO(data)
        self._content_type = content_type
        self._max_bytes = max_bytes
        self._read_total = 0
        self.closed = False

    @property
    def status_code(self) -> int:
        return 200

    @property
    def content_type(self) -> str | None:
        return self._content_type

    @property
    def headers(self) -> Mapping[str, str]:
        return {"content-type": self._content_type} if self._content_type else {}

    def read(self, size: int = 65536) -> bytes:
        chunk = self._buf.read(size)
        self._read_total += len(chunk)
        if self._max_bytes is not None and self._read_total > self._max_bytes:
            raise GitFetchError("Repository ref advertisement exceeded the size limit.")
        return chunk

    def close(self) -> None:
        self.closed = True


class _FixtureGitTransport:
    """Fake `GitTransport` that replays recorded wire bytes and records every request."""

    def __init__(self, responses: list[tuple[bytes, str | None]]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, str, bytes | None, int]] = []
        self.closed = False

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        max_response_bytes: int,
    ) -> _MemoryStream:
        del headers
        self.calls.append((method, url, body, max_response_bytes))
        assert self._responses, f"unexpected extra request: {method} {url}"
        data, content_type = self._responses.pop(0)
        return _MemoryStream(data, content_type=content_type, max_bytes=max_response_bytes)

    def close(self) -> None:
        self.closed = True


def _grant(
    host: str, path: str, responses: list[tuple[bytes, str | None]]
) -> tuple[FetchGrant, _FixtureGitTransport]:
    transport = _FixtureGitTransport(responses)
    return FetchGrant(target=GitRepoTarget(host=host, path=path), transport=transport), transport


def test_fetches_recorded_github_v2_smart_http_fixture_and_records_sha() -> None:
    grant, transport = _grant(
        "github.com",
        "octocat/Hello-World",
        [
            ((FIXTURES / "github_v2_info_refs.bin").read_bytes(), GIT_UPLOAD_PACK_ADVERTISEMENT_CT),
            ((FIXTURES / "github_v2_ls_refs.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
            ((FIXTURES / "github_v2_fetch.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ],
    )
    pack = bytearray()

    result = DulwichGitFetcher().fetch(
        grant, ref=None, depth=50, write_pack=lambda chunk: pack.extend(chunk) or len(chunk)
    )

    assert result.commit_sha == GITHUB_SHA
    assert result.resolved_ref == "refs/heads/master"
    assert pack.startswith(b"PACK")
    assert len(pack) > 100
    assert [call[:2] for call in transport.calls] == [
        ("GET", "https://github.com/octocat/Hello-World.git/info/refs?service=git-upload-pack"),
        ("POST", "https://github.com/octocat/Hello-World.git/git-upload-pack"),
        ("POST", "https://github.com/octocat/Hello-World.git/git-upload-pack"),
    ]
    fetch_body = transport.calls[2][2]
    assert fetch_body is not None
    assert f"want {GITHUB_SHA}".encode("ascii") in fetch_body
    assert b"deepen 50" in fetch_body
    assert b"packfile-uris" not in fetch_body
    assert b"thin-pack" not in fetch_body


def test_fetches_recorded_protocol_v1_smart_http_fixture() -> None:
    grant, transport = _grant(
        "gitlab.com",
        "acme/service",
        [
            (
                (FIXTURES / "protocol_v1_info_refs.bin").read_bytes(),
                GIT_UPLOAD_PACK_ADVERTISEMENT_CT,
            ),
            ((FIXTURES / "protocol_v1_fetch.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ],
    )
    pack = bytearray()

    result = DulwichGitFetcher().fetch(
        grant,
        ref="refs/heads/main",
        depth=10,
        write_pack=lambda chunk: pack.extend(chunk) or len(chunk),
    )

    assert result.commit_sha == SUBMODULE_SHA
    assert result.resolved_ref == "refs/heads/main"
    assert pack.startswith(b"PACK")
    assert len(transport.calls) == 2
    assert transport.calls[1][2] is not None
    assert b"deepen 10" in transport.calls[1][2]


def test_submodule_gitlink_and_lfs_pointer_are_never_followed() -> None:
    grant, transport = _grant(
        "github.com",
        "acme/with-submodule",
        [
            (
                (FIXTURES / "submodule_v2_info_refs.bin").read_bytes(),
                GIT_UPLOAD_PACK_ADVERTISEMENT_CT,
            ),
            ((FIXTURES / "submodule_v2_ls_refs.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
            ((FIXTURES / "submodule_v2_fetch.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ],
    )
    pack = bytearray()

    result = DulwichGitFetcher().fetch(
        grant, ref=None, depth=50, write_pack=lambda chunk: pack.extend(chunk) or len(chunk)
    )

    assert result.commit_sha == SUBMODULE_SHA
    assert result.resolved_ref == "refs/heads/main"
    # Only the target repository's smart-HTTP endpoints were touched; never the submodule URL.
    urls = {url for _, url, _, _ in transport.calls}
    assert urls == {
        "https://github.com/acme/with-submodule.git/info/refs?service=git-upload-pack",
        "https://github.com/acme/with-submodule.git/git-upload-pack",
    }
    # Confirm in the test only that the fetched pack actually carries the 160000 gitlink entry.
    pack_data = PackData.from_file(io.BytesIO(pack), SHA1, len(pack))
    trees: list[Tree] = []
    commits: list[Commit] = []
    for unpacked in pack_data.iter_unpacked():
        chunks = unpacked.decomp_chunks
        assert chunks is not None
        if unpacked.pack_type_num == Tree.type_num:
            obj = Tree.from_raw_chunks(Tree.type_num, chunks)
            assert isinstance(obj, Tree)
            trees.append(obj)
        elif unpacked.pack_type_num == Commit.type_num:
            obj = Commit.from_raw_chunks(Commit.type_num, chunks)
            assert isinstance(obj, Commit)
            commits.append(obj)
    assert commits
    gitlink_modes = [entry.mode for tree in trees for entry in tree.items() if entry.path == b"ext"]
    assert gitlink_modes == [0o160000]


def test_annotated_tag_v2_records_peeled_commit_sha() -> None:
    grant, _ = _grant(
        "github.com",
        "acme/tagged",
        [
            (
                (FIXTURES / "annotated_tag_v2_info_refs.bin").read_bytes(),
                GIT_UPLOAD_PACK_ADVERTISEMENT_CT,
            ),
            ((FIXTURES / "annotated_tag_v2_ls_refs.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
            ((FIXTURES / "annotated_tag_v2_fetch.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ],
    )
    pack = bytearray()

    result = DulwichGitFetcher().fetch(
        grant,
        ref="refs/tags/v1.0.0",
        depth=50,
        write_pack=lambda chunk: pack.extend(chunk) or len(chunk),
    )

    assert result.resolved_ref == "refs/tags/v1.0.0"
    assert result.commit_sha == TAG_COMMIT_SHA
    assert result.commit_sha != TAG_OBJECT_SHA
    assert pack.startswith(b"PACK")
    pack_data = PackData.from_file(io.BytesIO(pack), SHA1, len(pack))
    commit_shas = [
        Commit.from_raw_chunks(Commit.type_num, unpacked.decomp_chunks).id.decode("ascii")
        for unpacked in pack_data.iter_unpacked()
        if unpacked.pack_type_num == Commit.type_num and unpacked.decomp_chunks is not None
    ]
    assert TAG_COMMIT_SHA in commit_shas


def test_annotated_tag_v1_records_peeled_commit_sha() -> None:
    grant, _ = _grant(
        "gitlab.com",
        "acme/tagged",
        [
            (
                (FIXTURES / "annotated_tag_v1_info_refs.bin").read_bytes(),
                GIT_UPLOAD_PACK_ADVERTISEMENT_CT,
            ),
            ((FIXTURES / "annotated_tag_v1_fetch.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ],
    )
    pack = bytearray()

    result = DulwichGitFetcher().fetch(
        grant,
        ref="refs/tags/v1.0.0",
        depth=50,
        write_pack=lambda chunk: pack.extend(chunk) or len(chunk),
    )

    assert result.resolved_ref == "refs/tags/v1.0.0"
    assert result.commit_sha == TAG_COMMIT_SHA
    assert result.commit_sha != TAG_OBJECT_SHA
    assert pack.startswith(b"PACK")


def test_unadvertised_ref_fails_before_requesting_a_pack() -> None:
    grant, transport = _grant(
        "github.com",
        "octocat/Hello-World",
        [
            ((FIXTURES / "github_v2_info_refs.bin").read_bytes(), GIT_UPLOAD_PACK_ADVERTISEMENT_CT),
            ((FIXTURES / "github_v2_ls_refs.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ],
    )

    with pytest.raises(GitFetchError, match="not advertised"):
        DulwichGitFetcher().fetch(
            grant,
            ref="refs/heads/does-not-exist",
            depth=50,
            write_pack=len,
        )
    # Never sent a fetch POST after ls-refs didn't contain the exact ref.
    assert len(transport.calls) == 2


def test_dumb_http_content_type_is_refused() -> None:
    grant, transport = _grant(
        "github.com",
        "acme/dumb",
        [(b"7fd1a60b01f91b314f59955a4e4d4e80d8edf11d\trefs/heads/main\n", "text/plain")],
    )

    with pytest.raises(GitFetchError, match="smart HTTP"):
        DulwichGitFetcher().fetch(grant, ref=None, depth=50, write_pack=len)
    assert len(transport.calls) == 1


def test_oversized_v2_ls_refs_advertisement_uses_the_ref_cap() -> None:
    grant, _ = _grant(
        "github.com",
        "octocat/Hello-World",
        [
            ((FIXTURES / "github_v2_info_refs.bin").read_bytes(), GIT_UPLOAD_PACK_ADVERTISEMENT_CT),
            ((FIXTURES / "github_v2_ls_refs.bin").read_bytes(), GIT_UPLOAD_PACK_RESULT_CT),
        ],
    )

    with pytest.raises(GitFetchError, match="ref advertisement"):
        DulwichGitFetcher(max_ref_advertisement_bytes=32).fetch(
            grant, ref=None, depth=50, write_pack=len
        )


def test_send_pack_is_forbidden() -> None:
    grant, _ = _grant("github.com", "acme/app", [])
    client = _GuardedHttpGitClient(grant.target.base_url, grant.transport)

    with pytest.raises(ScopePolicyError, match="Pushing"):
        client.send_pack("", lambda refs: refs, lambda *a, **k: (0, iter(())))


def test_git_fetcher_never_references_get_transport_and_path() -> None:
    source = Path(git_fetcher.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    names = (
        {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        | {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        | {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
    )
    assert "get_transport_and_path" not in names
