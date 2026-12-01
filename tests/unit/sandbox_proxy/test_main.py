"""Proxy start-up: the staging root it admits bind sources under must be safe (#214)."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from attacksurf.sandbox_proxy import __main__ as proxy_main


class FakeServer:
    def __init__(self) -> None:
        self.served = False

    def serve_forever(self) -> None:
        self.served = True


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[FakeServer]:
    record: list[FakeServer] = []

    def make_server(*_args: Any, **_kwargs: Any) -> FakeServer:
        server = FakeServer()
        record.append(server)
        return server

    monkeypatch.setattr(proxy_main, "make_server", make_server)
    return record


@pytest.fixture
def configure(clean_env: pytest.MonkeyPatch, tmp_path: Path) -> Callable[..., Path]:
    """Set the proxy's environment; returns the default (valid) staging root."""
    lock = tmp_path / "images.lock"
    lock.write_text("{}")
    root = tmp_path / "artifacts"
    root.mkdir(mode=0o755)

    def apply(*, artifact_root: Path | None = None) -> Path:
        target = tmp_path / "artifacts" if artifact_root is None else artifact_root
        values = {
            "SANDBOX_IMAGES_LOCK": str(lock),
            "SANDBOX_ARTIFACT_ROOT": str(target),
        }
        for name, value in values.items():
            clean_env.setenv(name, value)
        return target

    return apply


def test_main_serves_with_a_safe_staging_root(
    configure: Callable[..., Path], started: list[FakeServer]
) -> None:
    root = configure()

    proxy_main.main()

    (server,) = started
    assert server.served
    assert root.is_dir()


def test_main_creates_a_missing_staging_root(
    configure: Callable[..., Path], started: list[FakeServer], tmp_path: Path
) -> None:
    root = configure(artifact_root=tmp_path / "absent")

    proxy_main.main()

    assert root.is_dir()
    assert len(started) == 1


def test_main_exits_on_a_world_writable_staging_root(
    configure: Callable[..., Path], started: list[FakeServer], tmp_path: Path
) -> None:
    root = configure(artifact_root=tmp_path / "unsafe")
    root.mkdir()
    root.chmod(0o777)

    with pytest.raises(SystemExit) as exit_info:
        proxy_main.main()

    assert "staging root" in str(exit_info.value)
    assert started == []


def test_main_exits_on_a_symlinked_staging_root(
    configure: Callable[..., Path], started: list[FakeServer], tmp_path: Path
) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    configure(artifact_root=link)

    with pytest.raises(SystemExit):
        proxy_main.main()

    assert started == []
