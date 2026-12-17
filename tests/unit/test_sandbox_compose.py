"""The dev and production sandbox walls (ADRs 0016 and 0028), from rendered Compose config.

Nothing is started and the daemon isn't contacted. Only the committed file is rendered: no
`compose.override.yaml`, no `.env` and no shell variables. Failures name services, keys and
mounts, never environment values.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCKER = shutil.which("docker")

PROXY = "sandbox-proxy"
LAUNCHER = "sandbox-launcher"
WORKER = "worker-analysis"
PASSIVE = "worker-passive"
SANDBOX_SERVICES = (PROXY, LAUNCHER, WORKER)
STAGING_ROOT = "/var/lib/attacksurf/sandbox-staging"

# Exact, so any new variable shows up as a change here. Never add the database or Redis URL or an
# encryption key: these two services must not hold app secrets.
_BASE_SANDBOX_SETTINGS = frozenset(
    {"ENV", "SANDBOX_ALLOW_RUNC", "SANDBOX_ARTIFACT_ROOT", "SANDBOX_IMAGES_LOCK"}
)
PROXY_SETTINGS = _BASE_SANDBOX_SETTINGS | {"SANDBOX_PROXY_STATE_PATH"}
LAUNCHER_SETTINGS = _BASE_SANDBOX_SETTINGS | {"SANDBOX_FIXTURE_ANALYZERS"}

DOCKER_SOCKET = "/var/run/docker.sock"
SOURCE_TARGET = "/app/src"
SANDBOX_LOCK_TARGET = "/app/.sandbox"
PROXY_STATE_TARGET = "/var/lib/attacksurf/sandbox-proxy"
ARTIFACT_STORE_TARGET = "/var/lib/attacksurf/artifact-store"

Mount = tuple[str, str, str, bool]
"""Type, source, target and read-only flag."""


@pytest.fixture(scope="module")
def config(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _render_config(tmp_path_factory, "compose.yaml")


@pytest.fixture(scope="module")
def production(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _render_config(tmp_path_factory, "compose.prod.yaml")


def _render_config(tmp_path_factory: pytest.TempPathFactory, compose_file: str) -> dict[str, Any]:
    if DOCKER is None:
        reason = "the sandbox compose guard needs Docker Compose"
        if os.environ.get("CI") == "true":
            pytest.fail(f"{reason}; it must not be skipped in CI")
        pytest.skip(reason)

    # Compose reads `.env` for interpolation unless it is given another file.
    empty_env_file = tmp_path_factory.mktemp("compose") / "empty.env"
    empty_env_file.touch()
    env = {
        name: os.environ[name] for name in ("PATH", "HOME", "DOCKER_CONFIG") if name in os.environ
    }

    if compose_file == "compose.prod.yaml":
        env["SANDBOX_DOCKER_GID"] = "21415"  # synthetic host socket GID
    result = subprocess.run(  # noqa: S603 (fixed local Compose config, no daemon or secrets)
        [
            DOCKER,
            "compose",
            # Naming the file also keeps a local `compose.override.yaml` out.
            "-f",
            str(ROOT / compose_file),
            "--env-file",
            str(empty_env_file),
            "--profile",
            "sandbox",
            "config",
            "--no-env-resolution",
            "--format",
            "json",
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def services(config: dict[str, Any]) -> dict[str, Any]:
    return config["services"]


def mounts(service: dict[str, Any]) -> set[Mount]:
    return {
        (
            volume["type"],
            volume.get("source", ""),
            volume["target"],
            volume.get("read_only", False),
        )
        for volume in service.get("volumes", [])
    }


def source_mount(*, read_only: bool) -> Mount:
    return ("bind", str(ROOT / "src"), SOURCE_TARGET, read_only)


def local_lock_mount() -> Mount:
    return ("bind", str(ROOT / ".sandbox"), SANDBOX_LOCK_TARGET, True)


def test_only_the_sandbox_proxy_mounts_the_docker_socket(services: dict[str, Any]) -> None:
    holders = {
        name
        for name, service in services.items()
        for _, source, target, _ in mounts(service)
        if "docker.sock" in source or "docker.sock" in target
    }

    assert holders == {PROXY}, f"services mounting the Docker socket: {sorted(holders)}"


@pytest.mark.parametrize(
    ("name", "allowed"), [(PROXY, PROXY_SETTINGS), (LAUNCHER, LAUNCHER_SETTINGS)]
)
def test_sandbox_services_get_only_their_own_settings(
    services: dict[str, Any], name: str, allowed: frozenset[str]
) -> None:
    keys = set(services[name]["environment"])
    other_sources = sorted({"env_file", "secrets"} & set(services[name]))

    assert keys == allowed, (
        f"{name}: forbidden keys {sorted(keys - allowed)}, missing keys {sorted(allowed - keys)}"
    )
    assert not other_sources, f"{name} must not use {other_sources}"


@pytest.mark.parametrize(
    ("config_name", "app_link"), [("config", "default"), ("production", "internal")]
)
def test_proxy_network_is_reachable_only_by_launcher(
    request: pytest.FixtureRequest, config_name: str, app_link: str
) -> None:
    rendered = request.getfixturevalue(config_name)
    services = rendered["services"]
    proxy_link, launcher_link = "sandbox-proxy", "sandbox-launcher"
    assert set(services[PROXY]["networks"]) == {proxy_link}
    assert set(services[LAUNCHER]["networks"]) == {launcher_link, proxy_link}
    assert set(services[WORKER]["networks"]) == {app_link, launcher_link}
    for link, expected in ((proxy_link, {LAUNCHER, PROXY}), (launcher_link, {WORKER, LAUNCHER})):
        assert rendered["networks"][link].get("internal") is True
        assert {
            name for name, svc in services.items() if link in svc.get("networks", {})
        } == expected
    for name, service in services.items():
        assert not service.get("network_mode"), name


def test_launcher_mounts_the_artifact_root_read_only_at_the_same_path(
    services: dict[str, Any],
) -> None:
    launcher = services[LAUNCHER]
    # The same path inside and out: Docker resolves the analyzer's bind source on the host.
    root = launcher["environment"]["SANDBOX_ARTIFACT_ROOT"]
    expected = {source_mount(read_only=True), local_lock_mount(), ("bind", root, root, True)}

    found = mounts(launcher)

    assert found == expected, (
        f"{LAUNCHER}: unexpected mounts {sorted(found - expected)}, "
        f"missing mounts {sorted(expected - found)}"
    )


def test_proxy_mounts_only_the_socket_source_and_the_staging_root(
    services: dict[str, Any],
) -> None:
    root = services[PROXY]["environment"]["SANDBOX_ARTIFACT_ROOT"]
    expected = {
        source_mount(read_only=True),
        local_lock_mount(),
        # Read-only: the proxy checks the root but never reads the plaintext inside it (#214).
        ("bind", root, root, True),
        ("volume", "sandbox-proxy-state", PROXY_STATE_TARGET, False),
        ("bind", DOCKER_SOCKET, DOCKER_SOCKET, False),
    }

    found = mounts(services[PROXY])

    assert found == expected, (
        f"{PROXY}: unexpected mounts {sorted(found - expected)}, "
        f"missing mounts {sorted(expected - found)}"
    )


def test_analysis_worker_stages_artifacts_without_the_docker_socket(
    services: dict[str, Any],
) -> None:
    worker = services[WORKER]
    root = services[LAUNCHER]["environment"]["SANDBOX_ARTIFACT_ROOT"]
    worker_uses_same_root = worker["environment"].get("SANDBOX_ARTIFACT_ROOT") == root
    # Staging is read-write here: the worker puts the decrypted artifacts there (ADR 0028).
    expected = {
        source_mount(read_only=False),
        ("volume", "artifact-store", ARTIFACT_STORE_TARGET, False),
        ("bind", root, root, False),
    }

    found = mounts(worker)

    assert worker_uses_same_root, f"{WORKER} and {LAUNCHER} differ on SANDBOX_ARTIFACT_ROOT"
    assert found == expected, (
        f"{WORKER}: unexpected mounts {sorted(found - expected)}, "
        f"missing mounts {sorted(expected - found)}"
    )


@pytest.mark.parametrize("config_name", ["config", "production"])
def test_only_the_analysis_worker_knows_the_launcher_url(
    request: pytest.FixtureRequest, config_name: str
) -> None:
    services = request.getfixturevalue(config_name)["services"]
    key = "SANDBOX_LAUNCHER_URL"
    # A service with an env file must pin the key to "", or `.env` could supply a URL.
    wrong = sorted(
        name
        for name, service in services.items()
        if name != WORKER
        and service.get("environment", {}).get(key, None if service.get("env_file") else "") != ""
    )
    worker_has_launcher = services[WORKER]["environment"].get(key) == f"http://{LAUNCHER}:8791"

    assert not wrong, f"these services must have an empty {key}: {wrong}"
    assert worker_has_launcher, f"{WORKER} must point {key} at {LAUNCHER}"


@pytest.mark.parametrize("name", SANDBOX_SERVICES)
def test_sandbox_services_publish_no_ports_and_are_opt_in(
    services: dict[str, Any], name: str
) -> None:
    publishes_ports = bool(services[name].get("ports"))
    profiles = services[name].get("profiles", [])

    assert not publishes_ports, f"{name} must not publish host ports"
    assert profiles == ["sandbox"], f"{name} has profiles {profiles}"


@pytest.mark.parametrize("config_name", ["config", "production"])
def test_only_worker_passive_mounts_the_osv_volume(
    request: pytest.FixtureRequest, config_name: str
) -> None:
    rendered = request.getfixturevalue(config_name)
    services = rendered["services"]
    osv_holders = {
        name
        for name, service in services.items()
        for _, source, target, _ in mounts(service)
        if source == "osv" or target == "/var/lib/attacksurf/osv"
    }

    assert osv_holders == {PASSIVE}, f"services mounting OSV volume: {sorted(osv_holders)}"
    assert rendered["volumes"]["osv"]["name"] == "attacksurf_osv"


def test_production_sandbox_only_the_proxy_can_mount_the_socket(production: dict[str, Any]) -> None:
    services = production["services"]
    root = STAGING_ROOT
    # Exact bind sources: catches aliases, parent mounts (including /run, /var/run and /),
    # and a socket mounted at any container path. Named volumes cannot hide host binds.
    expected = {
        PROXY: {("bind", DOCKER_SOCKET, DOCKER_SOCKET, True), ("bind", root, root, True)},
        LAUNCHER: {("bind", root, root, True)},
        WORKER: {("bind", root, root, False)},
        PASSIVE: {("bind", root, root, False)},
    }
    for name, service in services.items():
        assert {mount for mount in mounts(service) if mount[0] == "bind"} == expected.get(
            name, set()
        ), name
        assert not service.get("volumes_from"), name
        assert not service.get("privileged"), name
    for volume in production["volumes"].values():
        assert volume.get("driver", "local") == "local"
        assert not volume.get("driver_opts")
        assert not volume.get("external")


def test_production_purge_consumer_can_sweep_staged_plaintext(production: dict[str, Any]) -> None:
    """Retention must be able to clear staged plaintext left behind by a crashed analysis worker.

    `services.artifacts.purge_expired` calls `sweep_staged()` on the passive queue; with no
    usable run root that sweep silently no-ops, so the decrypted upload would outlive the
    ciphertext and key the same run deleted.
    """
    services = production["services"]
    analysis_root = services[WORKER]["environment"]["SANDBOX_ARTIFACT_ROOT"]
    passive_root = services[PASSIVE]["environment"].get("SANDBOX_ARTIFACT_ROOT")

    assert passive_root == analysis_root
    assert ("bind", passive_root, passive_root, False) in mounts(services[PASSIVE])
    # Defining `volumes` on the service must not drop the encrypted store from the `*app` anchor.
    assert ("volume", "artifact-store", ARTIFACT_STORE_TARGET, False) in mounts(services[PASSIVE])


def test_production_sandbox_starts_hardened_without_app_secrets(production: dict[str, Any]) -> None:
    services = production["services"]
    for name in SANDBOX_SERVICES:
        service = services[name]
        assert not service.get("profiles"), name
        assert service["healthcheck"]["test"][0] != "NONE", name
        assert service["environment"]["ENV"] == "prod", name
        assert (
            service["environment"]["SANDBOX_ARTIFACT_ROOT"] == "/var/lib/attacksurf/sandbox-staging"
        )
        if name != WORKER:
            assert not {"env_file", "secrets", "configs"} & set(service), name
            assert not service.get("cap_add"), name
            assert set(service["environment"]) == (
                PROXY_SETTINGS if name == PROXY else LAUNCHER_SETTINGS
            )
            assert service["environment"]["SANDBOX_ALLOW_RUNC"] == "false", name
            assert service["environment"]["SANDBOX_IMAGES_LOCK"] == "/app/sandbox-images.lock", name
    assert services[LAUNCHER]["environment"]["SANDBOX_FIXTURE_ANALYZERS"] == "false"
    assert services[LAUNCHER]["depends_on"][PROXY]["condition"] == "service_healthy"
    assert services[PROXY]["group_add"] == ["21415"]
    assert all(not service.get("group_add") for name, service in services.items() if name != PROXY)
    assert services[PROXY]["image"] == services[LAUNCHER]["image"] == services["web"]["image"]
    assert ("volume", "sandbox-proxy-state", PROXY_STATE_TARGET, False) in mounts(services[PROXY])
    assert all(
        mount[1] != "artifact-store"
        for name in (PROXY, LAUNCHER)
        for mount in mounts(services[name])
    )


def test_production_lock_allows_only_real_analyzers_by_registry_digest() -> None:
    images = json.loads((ROOT / "sandbox-images.lock").read_text())
    assert set(images) == {
        "binary-android",
        "binary-native",
        "gitleaks",
        "opengrep",
        "osv-scanner",
        "repo-verify",
        "trivy",
    }
    for analyzer, image in images.items():
        assert re.fullmatch(
            rf"ghcr\.io/cpt9m0/attacksurf-sandbox-{analyzer}@sha256:[0-9a-f]{{64}}", image
        )
