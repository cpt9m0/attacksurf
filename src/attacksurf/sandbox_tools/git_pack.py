"""Read a fetched Git pack inside the sandbox (ADR 0017, #89).

Standard library only. The fetcher stores the pack the server sent as opaque bytes, so this is the
first place its objects are parsed, and it only ever runs in a networkless sandbox. Nothing here
runs `git`: the pack is indexed by its own framing (`zlib`, `hashlib`, `struct`) and every size is
counted while it is inflated, never trusted from a header.

An unusable pack (corrupt, truncated, thin, ambiguous, or past a cap) raises `ArchiveRejected` with
a fixed reason code, because a partial reading would look like "the file is absent".
"""

import hashlib
import mmap
import shutil
import zlib
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from attacksurf.sandbox_tools.extract import (
    ArchiveRejected,
    Caps,
    Manifest,
    TreeWriter,
    detect_format,
    extract_archive,
)

MAX_DELTA_DEPTH = 50
# Commits, trees and tags are kept so the commit graph can be read; blobs never are.
MAX_RETAINED_BYTES = 256 * 1024**2
_CACHE_BYTES = 64 * 1024**2
_CHUNK = 64 * 1024
_HEADER = 12
_SHA_LEN = 20
_COMMIT, _TREE, _BLOB, _TAG, _OFS_DELTA, _REF_DELTA = 1, 2, 3, 4, 6, 7
_NAMES = {_COMMIT: "commit", _TREE: "tree", _BLOB: "blob", _TAG: "tag"}
_REGULAR_MODES = frozenset({b"100644", b"100755"})
_HEX = frozenset("0123456789abcdef")


def _corrupt() -> ArchiveRejected:
    return ArchiveRejected("corrupt_archive")


@dataclass(frozen=True)
class PackInfo:
    """The commit graph of a fetched pack: where it ends and where history stops."""

    head_commit: str
    commits: int
    shallow_commits: tuple[str, ...]  # commits whose parents are not in the pack
    pack_sha: str


@dataclass(frozen=True)
class RootFile:
    present: bool  # a regular file of that name sits in the head commit's root tree
    oversized: bool
    content: bytes | None


@dataclass
class _Entry:
    kind: int
    size: int  # inflated size of this entry's own data (a delta's size for a delta)
    start: int  # where its zlib stream starts
    base: int | bytes | None  # ofs-delta base offset, ref-delta base sha, or None


class Pack:
    """An indexed pack. Use `open_pack`; the file stays mapped until `close`."""

    def __init__(self, path: Path, caps: Caps) -> None:
        self._caps = caps
        self._file = open(path, "rb")  # noqa: SIM115 (closed in `close`)
        try:
            self._buf: Any = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
        except ValueError:  # an empty file cannot be mapped, and is not a pack
            self._file.close()
            raise ArchiveRejected("unknown_format") from None
        except OSError:
            self._file.close()
            raise
        self._entries: dict[int, _Entry] = {}
        self._kinds: dict[int, int] = {}
        self._sizes: dict[int, int] = {}
        self._depth: dict[int, int] = {}
        self._sha_to_off: dict[bytes, int] = {}
        self._retained: dict[int, bytes] = {}
        self._retained_bytes = 0
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self._cache_bytes = 0
        self._total = 0
        pack_bytes = len(self._buf)
        self._allowed = min(caps.total_bytes, caps.ratio * pack_bytes)
        self._size_reason = (
            "ratio_cap" if caps.ratio * pack_bytes < caps.total_bytes else ("total_size_cap")
        )
        try:
            self._index()
        except ArchiveRejected:
            self.close()
            raise
        except (IndexError, ValueError, zlib.error, OverflowError):
            self.close()
            raise _corrupt() from None
        self.pack_sha = bytes(self._buf[-_SHA_LEN:]).hex()

    def close(self) -> None:
        self._cache.clear()
        self._retained.clear()
        try:
            self._buf.close()
        finally:
            self._file.close()

    def __enter__(self) -> "Pack":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- indexing ---------------------------------------------------------------------------

    def _index(self) -> None:
        buf = self._buf
        size = len(buf)
        if size < _HEADER + _SHA_LEN or bytes(buf[:4]) != b"PACK":
            raise ArchiveRejected("unknown_format")
        if int.from_bytes(buf[4:8], "big") != 2:  # noqa: PLR2004 (the only pack version in use)
            raise ArchiveRejected("unknown_format")
        count = int.from_bytes(buf[8:12], "big")
        if count > self._caps.entries:
            raise ArchiveRejected("entry_count_cap")
        self._check_trailer()
        pos = _HEADER
        for _ in range(count):
            pos = self._index_object(pos)
        if pos != size - _SHA_LEN:
            raise _corrupt()
        self._resolve_deltas()

    def _check_trailer(self) -> None:
        digest = hashlib.sha1(usedforsecurity=False)
        end = len(self._buf) - _SHA_LEN
        for start in range(0, end, _CHUNK):
            digest.update(self._buf[start : min(start + _CHUNK, end)])
        if digest.digest() != bytes(self._buf[end:]):
            raise _corrupt()

    def _index_object(self, offset: int) -> int:
        buf = self._buf
        pos = offset
        byte = buf[pos]
        pos += 1
        kind, size, shift = (byte >> 4) & 7, byte & 15, 4
        while byte & 0x80:
            byte = buf[pos]
            pos += 1
            size |= (byte & 0x7F) << shift
            shift += 7
            if shift > 63:  # noqa: PLR2004
                raise _corrupt()
        base: int | bytes | None = None
        if kind == _OFS_DELTA:
            byte = buf[pos]
            pos += 1
            distance = byte & 0x7F
            while byte & 0x80:
                byte = buf[pos]
                pos += 1
                distance = ((distance + 1) << 7) | (byte & 0x7F)
            base_offset = offset - distance
            if base_offset < _HEADER or base_offset >= offset:
                raise _corrupt()
            base = base_offset
        elif kind == _REF_DELTA:
            base = bytes(buf[pos : pos + _SHA_LEN])
            if len(base) != _SHA_LEN:
                raise _corrupt()
            pos += _SHA_LEN
        elif kind not in _NAMES:
            raise _corrupt()
        if size > self._caps.file_bytes:
            raise ArchiveRejected("file_size_cap")
        data, end = self._inflate(pos, size)
        self._entries[offset] = _Entry(kind, size, pos, base)
        if base is None:
            self._record(offset, kind, data)
        return end

    def _inflate(self, start: int, expected: int) -> tuple[bytes, int]:
        """Inflate one zlib stream that must be exactly `expected` bytes; return it and its end."""
        inflater = zlib.decompressobj()
        out: list[bytes] = []
        total = 0
        cursor = start
        limit = len(self._buf) - _SHA_LEN
        while not inflater.eof:
            chunk = bytes(self._buf[cursor : min(cursor + _CHUNK, limit)])
            if not chunk:
                raise _corrupt()
            cursor += len(chunk)
            pending = chunk
            while pending and not inflater.eof:
                data = inflater.decompress(pending, _CHUNK)
                total += len(data)
                if total > expected:
                    raise _corrupt()
                out.append(data)
                pending = inflater.unconsumed_tail
        if total != expected:
            raise _corrupt()
        return b"".join(out), cursor - len(inflater.unused_data)

    def _count(self, size: int) -> None:
        self._total += size
        if self._total > self._allowed:
            raise ArchiveRejected(self._size_reason)

    def _record(self, offset: int, kind: int, data: bytes) -> None:
        """Index one fully resolved object: its type, size and SHA-1."""
        self._count(len(data))
        digest = hashlib.sha1(f"{_NAMES[kind]} {len(data)}\0".encode(), usedforsecurity=False)
        digest.update(data)
        self._kinds[offset] = kind
        self._sizes[offset] = len(data)
        self._sha_to_off[digest.digest()] = offset
        if kind != _BLOB:
            self._retained_bytes += len(data)
            if self._retained_bytes > MAX_RETAINED_BYTES:
                raise ArchiveRejected("total_size_cap")
            self._retained[offset] = data

    def _resolve_deltas(self) -> None:
        pending = [offset for offset, entry in self._entries.items() if entry.base is not None]
        while pending:
            waiting: list[int] = []
            for offset in pending:
                base_offset = self._base_offset(self._entries[offset])
                if base_offset is None or base_offset not in self._kinds:
                    waiting.append(offset)
                    continue
                depth = self._depth.get(base_offset, 0) + 1
                if depth > MAX_DELTA_DEPTH:
                    raise ArchiveRejected("depth_cap")
                self._depth[offset] = depth
                kind, data = self._object_at(offset)
                self._record(offset, kind, data)
            if len(waiting) == len(pending):
                raise _corrupt()  # a thin pack, or a base that never arrives
            pending = waiting

    def _base_offset(self, entry: _Entry) -> int | None:
        base = entry.base
        return base if isinstance(base, int) else self._sha_to_off.get(bytes(base or b""))

    # -- reading ----------------------------------------------------------------------------

    def _object_at(self, offset: int) -> tuple[int, bytes]:
        """The type and data of the object at `offset`, resolving its delta chain."""
        if offset in self._retained:
            return self._kinds[offset], self._retained[offset]
        cached = self._cache.get(offset)
        if cached is not None:
            self._cache.move_to_end(offset)
            return self._kinds[offset], cached
        entry = self._entries[offset]
        data, _ = self._inflate(entry.start, entry.size)
        if entry.base is None:
            kind = entry.kind
        else:
            base_offset = self._base_offset(entry)
            if base_offset is None:
                raise _corrupt()
            kind, base_data = self._object_at(base_offset)
            data = _apply_delta(base_data, data, self._caps.file_bytes)
        self._remember(offset, data)
        return kind, data

    def _remember(self, offset: int, data: bytes) -> None:
        if len(data) > _CACHE_BYTES:
            return
        self._cache[offset] = data
        self._cache_bytes += len(data)
        while self._cache_bytes > _CACHE_BYTES:
            _, evicted = self._cache.popitem(last=False)
            self._cache_bytes -= len(evicted)

    def _by_sha(self, sha: bytes, kind: int) -> bytes:
        offset = self._sha_to_off.get(sha)
        if offset is None or self._kinds[offset] != kind:
            raise _corrupt()
        return self._object_at(offset)[1]

    # -- public views -----------------------------------------------------------------------

    def info(self) -> PackInfo:
        """The one tip commit and the commits whose history was cut off."""
        commits: dict[str, tuple[str, tuple[str, ...]]] = {}
        for offset, kind in self._kinds.items():
            if kind == _COMMIT:
                sha = _object_hex(kind, self._retained[offset])
                commits[sha] = _parse_commit(self._retained[offset])
        referenced = {parent for _tree_sha, parents in commits.values() for parent in parents}
        tips = sorted(set(commits) - referenced)
        if len(tips) != 1:
            raise _corrupt()  # none, or several: which commit to read would be a guess
        head = tips[0]
        if bytes.fromhex(commits[head][0]) not in self._sha_to_off:
            raise _corrupt()
        shallow = sorted(
            sha
            for sha, (_tree, parents) in commits.items()
            if any(p not in commits for p in parents)
        )
        return PackInfo(head, len(commits), tuple(shallow), self.pack_sha)

    def extract(self, dest: Path, info: PackInfo) -> Manifest:
        """Materialize the tip without checkout filters, gitlinks or symlinks."""
        dest.mkdir(mode=0o700)
        try:
            writer = TreeWriter(dest, self._caps, len(self._buf))
            root, _ = _parse_commit(self._head_data(info.head_commit))
            self._extract_tree(bytes.fromhex(root), "", writer)
            return Manifest(
                "git_pack", tuple(writer.files), tuple(writer.skipped), writer.total_bytes
            )
        except BaseException:
            shutil.rmtree(dest, ignore_errors=True)
            raise

    def _extract_tree(self, sha: bytes, prefix: str, writer: TreeWriter) -> None:
        seen: set[str] = set()
        for mode, raw_name, child in _tree_entries(self._by_sha(sha, _TREE)):
            try:
                name = raw_name.decode("utf-8")
            except UnicodeDecodeError:
                raise ArchiveRejected("invalid_name") from None
            if "/" in name or name.lower() in {"", ".", "..", ".git"}:
                raise ArchiveRejected("unsafe_path")
            if name in seen:
                raise ArchiveRejected("duplicate_path")
            seen.add(name)
            path = prefix + name
            if mode == b"40000":
                writer.add_dir(path)
                self._extract_tree(child, path + "/", writer)
            elif mode in _REGULAR_MODES:
                writer.add_file(path, (self._by_sha(child, _BLOB),))
            elif mode == b"120000":
                writer.skip(path, "symlink")
            elif mode == b"160000":
                writer.skip(path, "gitlink")
            else:
                raise _corrupt()

    def read_root_file(self, name: str, *, max_bytes: int) -> tuple[PackInfo, RootFile]:
        """`name` in the head commit's root tree, if it is a regular file (never a link)."""
        info = self.info()
        root_sha = bytes.fromhex(_parse_commit(self._head_data(info.head_commit))[0])
        wanted = name.encode()
        for mode, entry_name, sha in _tree_entries(self._by_sha(root_sha, _TREE)):
            if entry_name != wanted:
                continue
            offset = self._sha_to_off.get(sha)
            if mode not in _REGULAR_MODES or offset is None or self._kinds[offset] != _BLOB:
                return info, RootFile(present=False, oversized=False, content=None)
            if self._sizes[offset] > max_bytes:
                return info, RootFile(present=True, oversized=True, content=None)
            return info, RootFile(present=True, oversized=False, content=self._object_at(offset)[1])
        return info, RootFile(present=False, oversized=False, content=None)

    def _head_data(self, head: str) -> bytes:
        for offset, kind in self._kinds.items():
            if kind == _COMMIT and _object_hex(kind, self._retained[offset]) == head:
                return self._retained[offset]
        raise _corrupt()


def _object_hex(kind: int, data: bytes) -> str:
    header = f"{_NAMES[kind]} {len(data)}\0".encode()
    return hashlib.sha1(header + data, usedforsecurity=False).hexdigest()


def _parse_commit(data: bytes) -> tuple[str, tuple[str, ...]]:
    """`(tree sha, parent shas)` from the header lines of a commit object."""
    tree: str | None = None
    parents: list[str] = []
    for line in data.split(b"\n\n", 1)[0].split(b"\n"):
        key, _, value = line.partition(b" ")
        text = value.decode("ascii", "replace")
        if key not in (b"tree", b"parent"):
            continue
        if len(text) != 2 * _SHA_LEN or not set(text) <= _HEX:
            raise _corrupt()
        if key == b"tree":
            if tree is not None:
                raise _corrupt()
            tree = text
        else:
            parents.append(text)
    if tree is None:
        raise _corrupt()
    return tree, tuple(parents)


def _tree_entries(data: bytes) -> Iterator[tuple[bytes, bytes, bytes]]:
    """`(mode, name, sha)` for each entry of a tree object; anything malformed is corrupt."""
    pos = 0
    while pos < len(data):
        space = data.find(b" ", pos)
        nul = data.find(b"\0", space + 1) if space >= 0 else -1
        if space < 0 or nul < 0 or nul + 1 + _SHA_LEN > len(data):
            raise _corrupt()
        yield data[pos:space], data[space + 1 : nul], data[nul + 1 : nul + 1 + _SHA_LEN]
        pos = nul + 1 + _SHA_LEN


def _delta_size(delta: bytes, pos: int) -> tuple[int, int]:
    size = shift = 0
    while True:
        byte = delta[pos]
        pos += 1
        size |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return size, pos
        if shift > 63:  # noqa: PLR2004
            raise _corrupt()


def _copy_op(op: int, delta: bytes, pos: int) -> tuple[int, int, int]:
    """`(offset, size, next position)` of a delta copy instruction."""
    offset = size = 0
    for bit in range(4):
        if op & (1 << bit):
            offset |= delta[pos] << (8 * bit)
            pos += 1
    for bit in range(3):
        if op & (0x10 << bit):
            size |= delta[pos] << (8 * bit)
            pos += 1
    return offset, size or 0x10000, pos


def _apply_delta(base: bytes, delta: bytes, max_result: int) -> bytes:
    """Apply a Git delta to `base`; the sizes the delta declares must hold exactly."""
    try:
        source_size, pos = _delta_size(delta, 0)
        target_size, pos = _delta_size(delta, pos)
        if source_size != len(base):
            raise _corrupt()
        if target_size > max_result:
            raise ArchiveRejected("file_size_cap")
        out = bytearray()
        while pos < len(delta):
            op = delta[pos]
            pos += 1
            if op & 0x80:
                offset, size, pos = _copy_op(op, delta, pos)
                if offset + size > len(base):
                    raise _corrupt()
                out += base[offset : offset + size]
            elif op and pos + op <= len(delta):
                out += delta[pos : pos + op]
                pos += op
            else:
                raise _corrupt()  # opcode 0 is reserved; an insert may not run past the delta
            if len(out) > target_size:
                raise _corrupt()
    except IndexError:
        raise _corrupt() from None
    if len(out) != target_size:
        raise _corrupt()
    return bytes(out)


def open_pack(path: Path, caps: Caps | None = None) -> Pack:
    """Index the pack at `path`, or raise `ArchiveRejected` and leave nothing open."""
    return Pack(path, caps or Caps())


def extract_repository(
    artifact: Path, dest: Path, caps: Caps | None = None
) -> tuple[Manifest, PackInfo | None]:
    """Extract an uploaded archive or the single tip of a fetched pack."""
    with artifact.open("rb") as source:
        head = source.read(512)
    # Archive magic takes precedence, including TAR uploads with arbitrary leading bytes.
    if not head.startswith(b"PACK") or detect_format(head) is not None:
        return extract_archive(artifact, dest, caps), None
    with open_pack(artifact, caps) as pack:
        info = pack.info()
        return pack.extract(dest, info), info
