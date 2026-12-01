"""The staging root rules: a root another account owns or can write is refused (#214)."""

import os
import stat
from pathlib import Path

import pytest

from attacksurf.sandbox_staging import (
    STAGING_ROOT_MODE,
    UnsafeStagingRoot,
    ensure_staging_root,
)


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# --- A. Accepted roots ---------------------------------------------------------------------------


def test_existing_safe_root_is_returned_unchanged(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    root.mkdir(mode=0o755)

    assert ensure_staging_root(root) == root
    assert mode_of(root) == 0o755


def test_missing_root_is_created_traversable_for_the_sandbox_user(tmp_path: Path) -> None:
    root = tmp_path / "nested" / "artifacts"

    assert ensure_staging_root(root) == root

    mode = mode_of(root)
    assert mode == STAGING_ROOT_MODE
    # uid 65532 has no relation to the service user: it can only enter and read through "other".
    assert mode & stat.S_IXOTH
    assert mode & stat.S_IROTH


def test_created_root_ignores_a_restrictive_umask(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    previous = os.umask(0o077)
    try:
        ensure_staging_root(root)
    finally:
        os.umask(previous)

    assert mode_of(root) == STAGING_ROOT_MODE
    assert mode_of(root) & stat.S_IXOTH


# --- B. Refusals ---------------------------------------------------------------------------------


def test_symlinked_root_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir(mode=0o755)
    link = tmp_path / "artifacts"
    link.symlink_to(real)

    with pytest.raises(UnsafeStagingRoot, match="symlink"):
        ensure_staging_root(link)


def test_root_owned_by_another_user_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"
    root.mkdir(mode=0o755)

    with pytest.raises(UnsafeStagingRoot, match="owned by another user"):
        ensure_staging_root(root, owner_uid=os.geteuid() + 1)


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777])
def test_root_writable_by_group_or_others_is_refused(tmp_path: Path, mode: int) -> None:
    root = tmp_path / "artifacts"
    root.mkdir()
    root.chmod(mode)

    with pytest.raises(UnsafeStagingRoot, match="writable by group or others"):
        ensure_staging_root(root)


def test_root_only_its_owner_can_enter_is_accepted(tmp_path: Path) -> None:
    # pytest's tmp dirs and `umask 077` produce a 0700 root; Docker traverses it as root, and the
    # sandbox only ever sees the bind-mounted artifact directory inside it.
    root = tmp_path / "artifacts"
    root.mkdir()
    root.chmod(0o700)

    assert ensure_staging_root(root) == root


def test_regular_file_instead_of_a_root_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "artifacts"
    path.write_text("not a directory")

    with pytest.raises(UnsafeStagingRoot, match="not a directory"):
        ensure_staging_root(path)


def test_root_under_a_regular_file_is_refused(tmp_path: Path) -> None:
    parent = tmp_path / "file"
    parent.write_text("a file cannot be a parent")

    with pytest.raises(UnsafeStagingRoot, match="cannot be inspected"):
        ensure_staging_root(parent / "artifacts")


def test_root_that_cannot_be_created_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "artifacts"
    real_mkdir = os.mkdir

    def denied(path: object, mode: int = 0o777, **kwargs: object) -> None:
        if Path(str(path)) == root:
            raise PermissionError("denied")
        real_mkdir(path, mode, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "mkdir", denied)

    with pytest.raises(UnsafeStagingRoot, match="cannot be created"):
        ensure_staging_root(root)


def test_a_root_created_by_another_account_mid_creation_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lstat/`mkdir` gap is a race: the entry that appears is refused, never chmod'ed.

    Regression for a review finding: `mkdir(exist_ok=True)` accepted the planted symlink and the
    following `chmod` changed the target directory's mode with the service's privileges.
    """
    root = tmp_path / "artifacts"
    target = tmp_path / "private"
    target.mkdir(mode=0o700)
    real_mkdir = os.mkdir

    def racing_mkdir(path: object, mode: int = 0o777, **kwargs: object) -> None:
        if Path(str(path)) == root:
            root.symlink_to(target)
            raise FileExistsError("created meanwhile")
        real_mkdir(path, mode, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "mkdir", racing_mkdir)

    with pytest.raises(UnsafeStagingRoot, match="changed while it was created"):
        ensure_staging_root(root)

    monkeypatch.undo()
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
