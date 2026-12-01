"""Ownership and mode rules for the sandbox staging root (#214).

The staging root (`SANDBOX_ARTIFACT_ROOT`) holds decrypted artifacts, and Docker resolves the
analyzer's bind source on the host. A root another account created, or can write, is a way to read
that plaintext or to plant a symlink between the launcher's check and Docker's bind mount. So every
process that reads or writes the root refuses one it does not exclusively own, and creates a
missing one with a mode the sandbox uid (65532) can still traverse.

Fixed messages only: callers log a reason, never the path, and the path may name a host layout.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

# Owner writable; everyone else read and traverse. The staged directory and file inside use the
# same rule (0755/0644 in `infra.storage`), because the analyzer runs as another uid (65532).
STAGING_ROOT_MODE = 0o755


class UnsafeStagingRoot(Exception):
    """The staging root is unusable: missing and uncreatable, a symlink, another user's, writable
    by group or others, or not traversable by the sandbox user."""


def ensure_staging_root(root: Path, *, owner_uid: int | None = None) -> Path:
    """Return `root` once it is a safe staging directory, creating it if it is missing.

    `owner_uid` defaults to the effective uid. Tests pass another value to exercise the refusal
    without needing a second account.
    """
    owner = os.geteuid() if owner_uid is None else owner_uid
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        info = _create(root)
    except OSError:
        raise UnsafeStagingRoot("the staging root cannot be inspected") from None
    if stat.S_ISLNK(info.st_mode):
        raise UnsafeStagingRoot("the staging root is a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise UnsafeStagingRoot("the staging root is not a directory")
    if info.st_uid != owner:
        raise UnsafeStagingRoot("the staging root is owned by another user")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise UnsafeStagingRoot("the staging root is writable by group or others")
    if not info.st_mode & stat.S_IXOTH:
        # A root only its owner can enter silently breaks every run as uid 65532.
        raise UnsafeStagingRoot("the staging root is not traversable by the sandbox user")
    return root


def _create(root: Path) -> os.stat_result:
    """Make `root` (and its parents) with an explicit mode, then describe it."""
    try:
        root.mkdir(mode=STAGING_ROOT_MODE, parents=True, exist_ok=True)
        # `mkdir`'s mode is filtered by the umask, so the sandbox bits are set afterwards.
        root.chmod(STAGING_ROOT_MODE)
        return os.lstat(root)
    except OSError:
        raise UnsafeStagingRoot("the staging root cannot be created") from None
