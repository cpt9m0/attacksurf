"""Builds Git packs for tests (#89): by hand, so deltas and hostile shapes are possible.

Nothing here runs `git`; `real_shallow_pack` is the one helper that does, and only to prove the
reader agrees with what a real server's `git` produces.
"""

import hashlib
import subprocess
import zlib
from collections.abc import Iterable
from pathlib import Path

COMMIT, TREE, BLOB, TAG, OFS_DELTA, REF_DELTA = 1, 2, 3, 4, 6, 7
_NAMES = {COMMIT: "commit", TREE: "tree", BLOB: "blob", TAG: "tag"}


def object_sha(kind: int, data: bytes) -> bytes:
    return hashlib.sha1(f"{_NAMES[kind]} {len(data)}\0".encode() + data).digest()  # noqa: S324


def _header(kind: int, size: int) -> bytes:
    byte = (kind << 4) | (size & 15)
    size >>= 4
    out = bytearray()
    while size:
        out.append(byte | 0x80)
        byte = size & 0x7F
        size >>= 7
    out.append(byte)
    return bytes(out)


def _ofs_distance(distance: int) -> bytes:
    out = bytearray([distance & 0x7F])
    distance >>= 7
    while distance:
        distance -= 1
        out.append(0x80 | (distance & 0x7F))
        distance >>= 7
    return bytes(reversed(out))


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def make_delta(base: bytes, suffix: bytes) -> bytes:
    """A delta that turns `base` into `base + suffix`: copy it all, then insert the rest."""
    body = bytearray(_varint(len(base)) + _varint(len(base) + len(suffix)))
    if base:
        size = len(base)
        flags, args = 0x80, bytearray()
        for bit in range(3):
            if size & (0xFF << (8 * bit)):
                flags |= 0x10 << bit
                args.append((size >> (8 * bit)) & 0xFF)
        body += bytes([flags]) + bytes(args)
    for start in range(0, len(suffix), 127):
        part = suffix[start : start + 127]
        body += bytes([len(part)]) + part
    return bytes(body)


class PackBuilder:
    """Appends objects; `build` adds the header and the SHA-1 trailer."""

    def __init__(self) -> None:
        self._body = bytearray()
        self._count = 0
        self._offsets: dict[bytes, int] = {}

    @property
    def _next_offset(self) -> int:
        return 12 + len(self._body)

    def add(self, kind: int, data: bytes) -> bytes:
        sha = object_sha(kind, data)
        self._offsets[sha] = self._next_offset
        self._body += _header(kind, len(data)) + zlib.compress(data)
        self._count += 1
        return sha

    def add_ofs_delta(self, base: bytes, base_data: bytes, suffix: bytes) -> bytes:
        """A blob stored as an offset delta against an earlier object; returns the blob's sha."""
        target = base_data + suffix
        delta = make_delta(base_data, suffix)
        offset = self._next_offset
        self._body += (
            _header(OFS_DELTA, len(delta))
            + _ofs_distance(offset - self._offsets[base])
            + zlib.compress(delta)
        )
        self._count += 1
        sha = object_sha(BLOB, target)
        self._offsets[sha] = offset
        return sha

    def add_ref_delta(self, base_sha: bytes, base_data: bytes, suffix: bytes) -> bytes:
        delta = make_delta(base_data, suffix)
        offset = self._next_offset
        self._body += _header(REF_DELTA, len(delta)) + base_sha + zlib.compress(delta)
        self._count += 1
        sha = object_sha(BLOB, base_data + suffix)
        self._offsets[sha] = offset
        return sha

    def build(self) -> bytes:
        data = b"PACK" + (2).to_bytes(4, "big") + self._count.to_bytes(4, "big") + bytes(self._body)
        return data + hashlib.sha1(data).digest()  # noqa: S324


def tree_data(entries: Iterable[tuple[str, str, bytes]]) -> bytes:
    """`(mode, name, sha)` entries as a tree object, in Git's byte order."""
    return b"".join(
        f"{mode} {name}".encode() + b"\0" + sha for mode, name, sha in sorted(entries, key=_name)
    )


def _name(entry: tuple[str, str, bytes]) -> str:
    return entry[1]


def commit_data(tree: bytes, parents: Iterable[bytes] = ()) -> bytes:
    lines = [f"tree {tree.hex()}", *(f"parent {parent.hex()}" for parent in parents)]
    ident = "a <a@example.com> 1700000000 +0000"
    lines += [f"author {ident}", f"committer {ident}", "", "message", ""]
    return "\n".join(lines).encode()


def single_commit_pack_and_head(
    files: dict[str, bytes], *, modes: dict[str, str] | None = None
) -> tuple[bytes, str]:
    """A depth-1 pack (one commit, root tree holding `files` as blobs) and that commit's sha."""
    builder = PackBuilder()
    entries = [
        ((modes or {}).get(name, "100644"), name, builder.add(BLOB, data))
        for name, data in files.items()
    ]
    tree = builder.add(TREE, tree_data(entries))
    head = builder.add(COMMIT, commit_data(tree))
    return builder.build(), head.hex()


def single_commit_pack(files: dict[str, bytes], *, modes: dict[str, str] | None = None) -> bytes:
    return single_commit_pack_and_head(files, modes=modes)[0]


def real_shallow_pack(work: Path, files: dict[str, str], *, depth: int, commits: int = 3) -> Path:
    """Fetch `depth` commits of a throwaway repository with the real `git`; return the `.pack`."""
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(work),
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }

    def git(cwd: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, env=env)  # noqa: S603, S607

    source = work / "source"
    source.mkdir()
    git(source, "init", "-b", "main")
    git(source, "config", "user.email", "a@example.com")
    git(source, "config", "user.name", "a")
    for index in range(commits):
        (source / f"file{index}.txt").write_text(f"revision {index}\n")
        if index == commits - 1:
            for name, text in files.items():
                (source / name).write_text(text)
        git(source, "add", "-A")
        git(source, "commit", "-m", f"c{index}")
    clone = work / "clone.git"
    subprocess.run(  # noqa: S603
        ["git", "clone", "--bare", f"--depth={depth}", f"file://{source}", str(clone)],  # noqa: S607
        check=True,
        capture_output=True,
        env=env,
    )
    (pack,) = (clone / "objects" / "pack").glob("*.pack")
    return pack


def secret_history_pack(
    secret: str, *, keep: bool, merge: bool = False, ignore: bool = False
) -> tuple[bytes, str, str]:
    """A synthetic credential at the shallow boundary, then kept or removed at HEAD."""
    builder = PackBuilder()
    contents = builder.add(BLOB, f'AWS_ACCESS_KEY_ID = "{secret}"\n'.encode())
    entries = [("100644", "settings.py", contents)]
    secret_tree = builder.add(TREE, tree_data(entries))
    introduced = builder.add(COMMIT, commit_data(secret_tree, [b"\x01" * 20]))
    final_files = list(entries) if keep else []
    if ignore:
        fingerprint = f"{introduced.hex()}:settings.py:aws-access-token:1\n"
        final_files.append(("100644", ".gitleaksignore", builder.add(BLOB, fingerprint.encode())))
    tip_tree = secret_tree if final_files == entries else builder.add(TREE, tree_data(final_files))
    parents = [introduced]
    if merge:
        parents.append(builder.add(COMMIT, commit_data(tip_tree, [b"\x02" * 20])))
    tip = builder.add(COMMIT, commit_data(tip_tree, parents))
    return builder.build(), tip.hex(), introduced.hex()
