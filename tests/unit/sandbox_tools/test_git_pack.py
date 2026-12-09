"""Tests for the stdlib-only pack reader and the ownership-proof wrapper (#89, ADR 0017)."""

import ast
import hashlib
import inspect
import json
import shutil
import sys
from pathlib import Path

import pytest

from attacksurf.sandbox_tools import git_pack, verify_repo
from attacksurf.sandbox_tools.extract import ArchiveRejected, Caps
from attacksurf.sandbox_tools.git_pack import open_pack
from tests.archive_fixtures import make_tar, member
from tests.git_pack_fixtures import (
    BLOB,
    COMMIT,
    TREE,
    PackBuilder,
    commit_data,
    real_shallow_pack,
    single_commit_pack,
    single_commit_pack_and_head,
    tree_data,
)

TOKEN_LINE = "attacksurf-verification=000000"


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "artifact"
    path.write_bytes(data)
    return path


def _read(path: Path, caps: Caps | None = None) -> git_pack.RootFile:
    with open_pack(path, caps) as pack:
        return pack.read_root_file(".attacksurf-verify", max_bytes=4096)[1]


def _reject(path: Path, caps: Caps | None = None) -> str:
    with pytest.raises(ArchiveRejected) as excinfo:
        _read(path, caps)
    return excinfo.value.reason


def test_reads_the_proof_file_from_the_head_commit_root(tmp_path: Path) -> None:
    pack = single_commit_pack({".attacksurf-verify": TOKEN_LINE.encode(), "README.md": b"hi\n"})

    found = _read(_write(tmp_path, pack))

    assert found == git_pack.RootFile(present=True, oversized=False, content=TOKEN_LINE.encode())


def test_reports_a_missing_proof_file_as_absent(tmp_path: Path) -> None:
    found = _read(_write(tmp_path, single_commit_pack({"README.md": b"hi\n"})))

    assert found.present is False
    assert found.content is None


def test_never_follows_a_symlink_named_like_the_proof_file(tmp_path: Path) -> None:
    pack = single_commit_pack(
        {".attacksurf-verify": b"/etc/passwd"}, modes={".attacksurf-verify": "120000"}
    )

    assert _read(_write(tmp_path, pack)).present is False


def test_ignores_a_proof_file_below_the_root(tmp_path: Path) -> None:
    builder = PackBuilder()
    blob = builder.add(BLOB, TOKEN_LINE.encode())
    sub = builder.add(TREE, tree_data([("100644", ".attacksurf-verify", blob)]))
    root = builder.add(TREE, tree_data([("40000", "docs", sub)]))
    builder.add(COMMIT, commit_data(root))

    assert _read(_write(tmp_path, builder.build())).present is False


def test_flags_a_proof_file_over_the_size_cap_without_reading_it(tmp_path: Path) -> None:
    found = _read(_write(tmp_path, single_commit_pack({".attacksurf-verify": b"x" * 5000})))

    assert found == git_pack.RootFile(present=True, oversized=True, content=None)


def test_resolves_a_blob_stored_as_an_offset_delta(tmp_path: Path) -> None:
    builder = PackBuilder()
    base = b"# notes\n" * 4
    base_sha = builder.add(BLOB, base)
    proof = builder.add_ofs_delta(base_sha, base, b"\n" + TOKEN_LINE.encode())
    root = builder.add(TREE, tree_data([("100644", ".attacksurf-verify", proof)]))
    builder.add(COMMIT, commit_data(root))

    found = _read(_write(tmp_path, builder.build()))

    assert found.content == base + b"\n" + TOKEN_LINE.encode()


def test_resolves_a_blob_stored_as_a_reference_delta(tmp_path: Path) -> None:
    builder = PackBuilder()
    base = b"seed text\n"
    base_sha = builder.add(BLOB, base)
    proof = builder.add_ref_delta(base_sha, base, TOKEN_LINE.encode())
    root = builder.add(TREE, tree_data([("100644", ".attacksurf-verify", proof)]))
    builder.add(COMMIT, commit_data(root))

    assert _read(_write(tmp_path, builder.build())).content == base + TOKEN_LINE.encode()


def test_reports_the_tip_commit_and_where_history_was_cut(tmp_path: Path) -> None:
    builder = PackBuilder()
    blob = builder.add(BLOB, b"x\n")
    tree = builder.add(TREE, tree_data([("100644", "a.txt", blob)]))
    missing_parent = hashlib.sha1(b"not in the pack").digest()  # noqa: S324
    old = builder.add(COMMIT, commit_data(tree, [missing_parent]))
    new = builder.add(COMMIT, commit_data(tree, [old]))
    path = _write(tmp_path, builder.build())

    with open_pack(path) as pack:
        info = pack.info()

    assert info.head_commit == new.hex()
    assert info.commits == 2
    assert info.shallow_commits == (old.hex(),)
    assert info.pack_sha == path.read_bytes()[-20:].hex()


def test_refuses_a_pack_with_two_tips(tmp_path: Path) -> None:
    builder = PackBuilder()
    blob = builder.add(BLOB, b"x\n")
    tree = builder.add(TREE, tree_data([("100644", "a.txt", blob)]))
    builder.add(COMMIT, commit_data(tree))
    other = builder.add(BLOB, b"y\n")
    other_tree = builder.add(TREE, tree_data([("100644", "a.txt", other)]))
    builder.add(COMMIT, commit_data(other_tree))

    assert _reject(_write(tmp_path, builder.build())) == "corrupt_archive"


def test_refuses_a_pack_without_a_commit(tmp_path: Path) -> None:
    builder = PackBuilder()
    builder.add(BLOB, b"x\n")

    assert _reject(_write(tmp_path, builder.build())) == "corrupt_archive"


def test_refuses_a_pack_whose_head_tree_is_missing(tmp_path: Path) -> None:
    builder = PackBuilder()
    builder.add(COMMIT, commit_data(hashlib.sha1(b"no tree").digest()))  # noqa: S324

    assert _reject(_write(tmp_path, builder.build())) == "corrupt_archive"


def test_refuses_a_bad_checksum(tmp_path: Path) -> None:
    pack = bytearray(single_commit_pack({"a": b"x"}))
    pack[-1] ^= 0xFF

    assert _reject(_write(tmp_path, bytes(pack))) == "corrupt_archive"


def test_refuses_a_truncated_pack(tmp_path: Path) -> None:
    pack = single_commit_pack({"a": b"x" * 100})

    assert _reject(_write(tmp_path, pack[: len(pack) // 2])) == "corrupt_archive"


def test_refuses_a_flipped_byte_inside_an_object(tmp_path: Path) -> None:
    pack = bytearray(single_commit_pack({"a": b"hello world"}))
    pack[20] ^= 0xFF
    # Keep the trailer valid so the damage is only found by reading the objects.
    pack[-20:] = hashlib.sha1(bytes(pack[:-20])).digest()  # noqa: S324

    assert _reject(_write(tmp_path, bytes(pack))) == "corrupt_archive"


def test_refuses_a_thin_pack(tmp_path: Path) -> None:
    builder = PackBuilder()
    absent = hashlib.sha1(b"base outside the pack").digest()  # noqa: S324
    blob = builder.add_ref_delta(absent, b"base", b"more")
    root = builder.add(TREE, tree_data([("100644", ".attacksurf-verify", blob)]))
    builder.add(COMMIT, commit_data(root))

    assert _reject(_write(tmp_path, builder.build())) == "corrupt_archive"


@pytest.mark.parametrize("data", [b"", b"not a pack at all, just text" * 3, b"PACK" + b"\0" * 40])
def test_refuses_what_is_not_a_version_two_pack(tmp_path: Path, data: bytes) -> None:
    assert _reject(_write(tmp_path, data)) == "unknown_format"


def test_refuses_trailing_bytes_after_the_last_object(tmp_path: Path) -> None:
    pack = single_commit_pack({"a": b"x"})
    padded = pack[:-20] + b"junk" + pack[-20:]
    padded = padded[:-20] + hashlib.sha1(padded[:-20]).digest()  # noqa: S324

    assert _reject(_write(tmp_path, padded)) == "corrupt_archive"


def test_refuses_an_object_count_over_the_cap(tmp_path: Path) -> None:
    path = _write(tmp_path, single_commit_pack({"a": b"x"}))

    assert _reject(path, Caps(entries=2)) == "entry_count_cap"


def test_refuses_an_object_over_the_per_file_cap(tmp_path: Path) -> None:
    path = _write(tmp_path, single_commit_pack({"a": b"x" * 2000}))

    assert _reject(path, Caps(file_bytes=1000)) == "file_size_cap"


def test_refuses_a_pack_that_inflates_past_the_ratio_cap(tmp_path: Path) -> None:
    path = _write(tmp_path, single_commit_pack({"a": b"\0" * 200_000}))

    assert _reject(path) == "ratio_cap"


def test_refuses_a_pack_that_inflates_past_the_total_cap(tmp_path: Path) -> None:
    path = _write(tmp_path, single_commit_pack({"a": b"abc" * 50}))

    assert _reject(path, Caps(total_bytes=100, ratio=10_000)) == "total_size_cap"


def test_refuses_a_delta_chain_deeper_than_the_cap(tmp_path: Path) -> None:
    builder = PackBuilder()
    data = b"start\n"
    sha = builder.add(BLOB, data)
    for _ in range(git_pack.MAX_DELTA_DEPTH + 1):
        sha = builder.add_ofs_delta(sha, data, b"+")
        data += b"+"
    root = builder.add(TREE, tree_data([("100644", ".attacksurf-verify", sha)]))
    builder.add(COMMIT, commit_data(root))

    assert _reject(_write(tmp_path, builder.build())) == "depth_cap"


def test_accepts_a_delta_chain_at_the_cap(tmp_path: Path) -> None:
    builder = PackBuilder()
    data = b"start\n"
    sha = builder.add(BLOB, data)
    for _ in range(git_pack.MAX_DELTA_DEPTH):
        sha = builder.add_ofs_delta(sha, data, b"+")
        data += b"+"
    root = builder.add(TREE, tree_data([("100644", ".attacksurf-verify", sha)]))
    builder.add(COMMIT, commit_data(root))

    assert _read(_write(tmp_path, builder.build())).content == data


def test_close_releases_the_file_even_when_the_pack_is_refused(tmp_path: Path) -> None:
    path = _write(tmp_path, b"PACK" + b"\0" * 40)

    with pytest.raises(ArchiveRejected):
        open_pack(path)
    path.unlink()  # nothing keeps it open


@pytest.mark.skipif(shutil.which("git") is None, reason="needs the git binary")
def test_agrees_with_a_pack_made_by_real_git(tmp_path: Path) -> None:
    pack = real_shallow_pack(
        tmp_path, {".attacksurf-verify": TOKEN_LINE + "\n"}, depth=2, commits=4
    )

    with open_pack(pack) as opened:
        info, found = opened.read_root_file(".attacksurf-verify", max_bytes=4096)

    assert found.content == (TOKEN_LINE + "\n").encode()
    assert info.commits == 2
    assert len(info.shallow_commits) == 1
    assert len(info.head_commit) == 40


# -- the sandbox wrapper ---------------------------------------------------------------------


def test_wrapper_prints_the_head_commit_and_the_proof_lines(tmp_path: Path) -> None:
    pack, head = single_commit_pack_and_head(
        {".attacksurf-verify": f"\n  {TOKEN_LINE}  \r\nsecond line\n\n".encode()}
    )

    code, payload = verify_repo.verify_pack(_write(tmp_path, pack))

    assert code == 0
    assert payload == {
        "version": 1,
        "status": "ok",
        "head_commit": head,
        "present": True,
        "oversized": False,
        "lines": [TOKEN_LINE, "second line"],
    }


def test_wrapper_reports_an_absent_file_without_lines(tmp_path: Path) -> None:
    code, payload = verify_repo.verify_pack(_write(tmp_path, single_commit_pack({"a": b"x"})))

    assert code == 0
    assert payload["present"] is False
    assert payload["lines"] == []


def test_wrapper_bounds_the_number_and_length_of_lines(tmp_path: Path) -> None:
    text = "\n".join(["y" * 400] + [f"line {i}" for i in range(100)])
    pack = single_commit_pack({".attacksurf-verify": text.encode()})

    _, payload = verify_repo.verify_pack(_write(tmp_path, pack))

    lines = payload["lines"]
    assert isinstance(lines, list)
    assert len(lines) == verify_repo.MAX_LINES
    assert len(lines[0]) == verify_repo.MAX_LINE_CHARS


def test_wrapper_exits_3_with_a_reason_for_a_refused_pack(tmp_path: Path) -> None:
    code, payload = verify_repo.verify_pack(_write(tmp_path, b"junk" * 20))

    assert (code, payload["status"], payload["reason"]) == (3, "rejected", "unknown_format")


def test_wrapper_exits_4_when_the_pack_cannot_be_read(tmp_path: Path) -> None:
    code, payload = verify_repo.verify_pack(tmp_path / "missing")

    assert (code, payload["status"], payload["reason"]) == (4, "error", "io_error")


def test_wrapper_cli_prints_one_json_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(tmp_path, single_commit_pack({".attacksurf-verify": b"x"}))

    code = verify_repo.main([str(path)])

    assert code == 0
    assert json.loads(capsys.readouterr().out)["status"] == "ok"


def test_wrapper_takes_only_the_pack_so_it_cannot_see_an_expected_token() -> None:
    assert list(inspect.signature(verify_repo.verify_pack).parameters) == ["artifact"]


@pytest.mark.parametrize("module", [git_pack, verify_repo])
def test_modules_import_only_the_stdlib_and_sandbox_tools(module: object) -> None:
    tree = ast.parse(Path(module.__file__).read_text())  # type: ignore[attr-defined]
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])

    assert imported <= sys.stdlib_module_names | {"attacksurf"}


@pytest.mark.parametrize("unsafe", [".git", ".GIT", ".", "..", "../outside", "a\\b"])
def test_pack_extraction_rejects_invalid_paths(tmp_path: Path, unsafe: str) -> None:
    path = _write(tmp_path, single_commit_pack({unsafe: b"data"}))
    dest = tmp_path / "tree"
    with pytest.raises(ArchiveRejected, match=r"unsafe_path|invalid_name"):
        git_pack.extract_repository(path, dest)
    assert not dest.exists()


def test_pack_extraction_uses_tree_limits_and_skips_links(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        single_commit_pack(
            {"regular": b"text", "link": b"/tmp", "submodule": b"unused"},
            modes={"link": "120000", "submodule": "160000"},
        ),
    )
    dest = tmp_path / "tree"
    with pytest.raises(ArchiveRejected, match="entry_count_cap"):
        git_pack.extract_repository(path, dest, Caps(entries=2))
    assert not dest.exists()

    manifest, info = git_pack.extract_repository(path, dest)
    assert manifest.format == "git_pack"
    assert info is not None
    assert {(item.path, item.reason) for item in manifest.skipped} == {
        ("link", "symlink"),
        ("submodule", "gitlink"),
    }
    assert tuple(dest.iterdir()) == (dest / "regular",)
    assert (dest / "regular").read_bytes() == b"text"


def test_tar_named_with_pack_prefix_follows_archive_path(tmp_path: Path) -> None:
    path = _write(tmp_path, make_tar([member("PACK-file.txt", b"archive content")]))
    assert path.read_bytes().startswith(b"PACK")
    manifest, pack = git_pack.extract_repository(path, tmp_path / "tree")
    assert manifest.format == "tar"
    assert pack is None
