"""Ownership-proof reader that runs inside the `repo-verify` sandbox image (ADR 0017, #89).

    python -m attacksurf.sandbox_tools.verify_repo <pack>

Standard library only. Reads `.attacksurf-verify` from the root of the fetched pack's head commit
and prints its lines. It never sees the expected token: the worker compares, so a hostile pack
can at worst fake its own file, which already takes write access to the repository.

Exit status: 0 ok, 3 the pack was refused, 4 the tool itself failed; each prints one JSON line.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from attacksurf.sandbox_tools.extract import ArchiveRejected
from attacksurf.sandbox_tools.git_pack import open_pack

CONTRACT_VERSION = 1
VERIFY_FILENAME = ".attacksurf-verify"
MAX_FILE_BYTES = 4096
MAX_LINES = 50
MAX_LINE_CHARS = 256
EXIT_OK = 0
EXIT_REJECTED = 3
EXIT_ERROR = 4


def verify_pack(artifact: Path) -> tuple[int, dict[str, object]]:
    """Read the proof file from `artifact`; return `(exit_code, payload)`."""
    try:
        with open_pack(artifact) as pack:
            info, found = pack.read_root_file(VERIFY_FILENAME, max_bytes=MAX_FILE_BYTES)
    except ArchiveRejected as rejected:
        return EXIT_REJECTED, {
            "version": CONTRACT_VERSION,
            "status": "rejected",
            "reason": rejected.reason,
        }
    except OSError:
        return EXIT_ERROR, {"version": CONTRACT_VERSION, "status": "error", "reason": "io_error"}
    lines: list[str] = []
    if found.content is not None:
        for raw in found.content.decode("utf-8", errors="replace").splitlines():
            line = raw.strip()
            if line:
                lines.append(line[:MAX_LINE_CHARS])
            if len(lines) >= MAX_LINES:
                break
    return EXIT_OK, {
        "version": CONTRACT_VERSION,
        "status": "ok",
        "head_commit": info.head_commit,
        "present": found.present,
        "oversized": found.oversized,
        "lines": lines,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="verify_repo", description=__doc__)
    parser.add_argument("artifact", type=Path)
    args = parser.parse_args(argv)
    code, payload = verify_pack(args.artifact)
    print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    return code


if __name__ == "__main__":
    sys.exit(main())
