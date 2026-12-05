"""Unit tests for system Celery tasks (`passive.vulnintel_sync`)."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import SecretStr

from attacksurf.domain.osv import OsvEcosystemDigest, OsvSnapshotSummary
from attacksurf.domain.vulnintel import SyncSummary
from attacksurf.workers import runtime
from attacksurf.workers.tasks import system as system_tasks
from tests.helpers import make_settings


class _DummySessionCtx:
    def __init__(self, session: object) -> None:
        self._session = session

    def __enter__(self) -> object:
        return self._session

    def __exit__(self, *_args: object) -> None:
        pass


class _DummyClient:
    def __init__(self, *, should_fail: bool = False) -> None:
        self.closed = False
        self.should_fail = should_fail

    def head(self, *_args: object, **_kwargs: object) -> object:
        raise NotImplementedError

    def get(self, *_args: object, **_kwargs: object) -> object:
        raise NotImplementedError

    def close(self) -> None:
        self.closed = True


def test_vulnintel_sync_task_runs_sync_passes_api_key_and_closes_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    client = _DummyClient()
    fake_session = object()
    settings = make_settings(nvd_api_key=SecretStr("secret-nvd-key"))

    monkeypatch.setattr(runtime, "settings", lambda: settings)
    monkeypatch.setattr(runtime, "vulnintel_http_client", lambda: client)
    monkeypatch.setattr(runtime, "session_factory", lambda: lambda: _DummySessionCtx(fake_session))

    def _fake_sync(session: object, http_client: object, *, nvd_api_key: str | None) -> SyncSummary:
        captured["session"] = session
        captured["client"] = http_client
        captured["nvd_api_key"] = nvd_api_key
        return SyncSummary(
            nvd_cves_upserted=2,
            nvd_ranges_upserted=3,
            kev_updated=1,
            epss_updated=2,
            nvd_cursor=datetime(2026, 11, 23, 3, 25, tzinfo=UTC),
            kev_catalog_version="2026.11.23",
            epss_model_date="2026-11-23",
        )

    monkeypatch.setattr(system_tasks.vulnintel, "sync_vuln_intel", _fake_sync)

    system_tasks.vulnintel_sync()

    assert captured == {
        "session": fake_session,
        "client": client,
        "nvd_api_key": "secret-nvd-key",
    }
    assert client.closed is True


def test_vulnintel_sync_task_closes_client_and_sanitizes_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _DummyClient()
    monkeypatch.setattr(runtime, "vulnintel_http_client", lambda: client)
    monkeypatch.setattr(runtime, "session_factory", lambda: lambda: _DummySessionCtx(object()))

    def _fail(*_args: object, **_kwargs: object) -> SyncSummary:
        raise ValueError("secret-leak-detail")

    monkeypatch.setattr(system_tasks.vulnintel, "sync_vuln_intel", _fail)

    with pytest.raises(RuntimeError, match=r"Vulnerability intelligence sync failed\.") as excinfo:
        system_tasks.vulnintel_sync()

    assert "secret-leak-detail" not in str(excinfo.value)
    assert client.closed is True


def test_osv_sync_task_runs_sync_with_configured_root_and_closes_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    client = _DummyClient()
    fake_session = object()
    settings = make_settings(osv_db_root="/srv/osv-db")

    monkeypatch.setattr(runtime, "settings", lambda: settings)
    monkeypatch.setattr(runtime, "osv_http_client", lambda: client)
    monkeypatch.setattr(runtime, "session_factory", lambda: lambda: _DummySessionCtx(fake_session))

    def _fake_sync(session: object, http_client: object, *, root: Path) -> OsvSnapshotSummary:
        captured["session"] = session
        captured["client"] = http_client
        captured["root"] = root
        return OsvSnapshotSummary(
            snapshot_id="20261201T034500Z-abcd1234",
            synced_at=datetime(2026, 12, 1, 3, 45, tzinfo=UTC),
            sha256="a" * 64,
            total_bytes=1024,
            ecosystems=(OsvEcosystemDigest("PyPI", "b" * 64, 1024),),
        )

    monkeypatch.setattr(system_tasks.osv, "sync_osv_database", _fake_sync)

    system_tasks.osv_sync()

    assert captured == {
        "session": fake_session,
        "client": client,
        "root": Path("/srv/osv-db"),
    }
    assert client.closed is True


def test_osv_sync_task_closes_client_and_sanitizes_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _DummyClient()
    monkeypatch.setattr(runtime, "osv_http_client", lambda: client)
    monkeypatch.setattr(runtime, "session_factory", lambda: lambda: _DummySessionCtx(object()))

    def _fail(*_args: object, **_kwargs: object) -> OsvSnapshotSummary:
        raise ValueError("internal-osv-detail")

    monkeypatch.setattr(system_tasks.osv, "sync_osv_database", _fail)

    with pytest.raises(RuntimeError, match=r"OSV database sync failed\.") as excinfo:
        system_tasks.osv_sync()

    assert "internal-osv-detail" not in str(excinfo.value)
    assert client.closed is True
