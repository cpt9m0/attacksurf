"""Unit tests for `sandbox_proxy.state` durable container tracking (#213)."""

import json
import stat
from pathlib import Path
from uuid import uuid4

from attacksurf.sandbox_proxy.state import ProxyStateSnapshot, load_state, save_state

CID_A = "a" * 64
CID_B = "b" * 64
PROXY_NAME = f"attacksurf-{uuid4().hex}"


def test_save_and_load_state_round_trip_with_private_mode(tmp_path: Path) -> None:
    state_file = tmp_path / "proxy" / "state.json"
    snapshot = ProxyStateSnapshot(
        containers={CID_A: (100.0, 1000.0)},
        pending={PROXY_NAME: 1100.0},
        strays=frozenset({CID_B}),
    )

    save_state(state_file, snapshot)

    assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
    loaded = load_state(state_file)
    assert loaded == snapshot


def test_load_state_filters_out_non_sandbox_container_names_and_bad_entries(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "version": 1,
                "containers": {
                    CID_A: [10.0, 20.0],
                    "attacksurf-web-1": [10.0, 20.0],
                    CID_B: [True, 20.0],
                },
                "pending": {
                    PROXY_NAME: 50.0,
                    "attacksurf-postgres-1": 50.0,
                    "attacksurf-worker-passive-1": 50.0,
                },
                "strays": [CID_B, "attacksurf-web-1", "attacksurf-redis-1", PROXY_NAME],
            }
        )
    )

    loaded = load_state(state_file)

    assert loaded.containers == {CID_A: (10.0, 20.0)}
    assert loaded.pending == {PROXY_NAME: 50.0}
    assert loaded.strays == frozenset({CID_B, PROXY_NAME})


def test_load_state_handles_missing_corrupt_and_symlink(tmp_path: Path) -> None:
    assert load_state(tmp_path / "missing.json") == ProxyStateSnapshot()

    bad = tmp_path / "bad.json"
    bad.write_text("{broken")
    assert load_state(bad) == ProxyStateSnapshot()

    wrong_ver = tmp_path / "v2.json"
    wrong_ver.write_text(json.dumps({"version": 2, "strays": [CID_A]}))
    assert load_state(wrong_ver) == ProxyStateSnapshot()

    real = tmp_path / "real.json"
    real.write_text(json.dumps({"version": 1, "strays": [CID_A]}))
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert load_state(link) == ProxyStateSnapshot()

    save_state(link, ProxyStateSnapshot(strays=frozenset({CID_B})))
    assert json.loads(real.read_text())["strays"] == [CID_A]
