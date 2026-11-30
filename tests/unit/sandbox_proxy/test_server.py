"""The proxy process: deny by default, forward only canonical requests, own containers only."""

import http.client
import json
import socket
import socketserver
import struct
import threading
from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path, PurePosixPath
from typing import Any

import pytest
from structlog.testing import capture_logs

from attacksurf.sandbox_proxy.policy import SandboxPolicy
from attacksurf.sandbox_proxy.server import (
    MAX_DOCKER_REPLY_BYTES,
    MAX_TRACKED_CONTAINERS,
    make_server,
)
from tests.docker_fakes import CREATED, DOCKER_INFO, HOST_DETAILS, FakeDocker, FakeRun, serving
from tests.unit.sandbox_proxy.test_policy import IMAGE, create_body

if not hasattr(socketserver, "UnixStreamServer"):
    # The proxy only runs on Linux; CI runs these tests, Windows dev machines can't.
    pytest.skip("needs Unix domain sockets", allow_module_level=True)

FOREIGN = "f" * 64
UNAVAILABLE = {"message": "Docker runtimes are unavailable."}


@pytest.fixture
def docker(tmp_path: Path) -> Iterator[FakeDocker]:
    with serving(FakeDocker(str(tmp_path / "d.sock"))) as server:
        yield server


@pytest.fixture
def proxy(docker: FakeDocker) -> Iterator[int]:
    policy = SandboxPolicy(
        images=frozenset({IMAGE}),
        runtimes=frozenset({"runsc"}),
        artifact_root=PurePosixPath("/srv/artifacts"),
        osv_image=None,
    )
    with serving(make_server("127.0.0.1", 0, policy, str(docker.server_address))) as server:
        yield server.server_address[1]


def call(
    port: int,
    method: str,
    target: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, target, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def create(port: int) -> tuple[int, bytes]:
    return call(port, "POST", "/containers/create", json.dumps(create_body()).encode())


def test_valid_create_is_forwarded_and_returns_the_container_id(
    proxy: int, docker: FakeDocker
) -> None:
    status, body = create(proxy)

    assert status == 201
    assert json.loads(body)["Id"] == CREATED
    assert docker.calls[0][0] == "POST"
    assert docker.calls[0][1].startswith("/containers/create?name=attacksurf-")


def test_unsafe_create_never_reaches_docker(proxy: int, docker: FakeDocker) -> None:
    unsafe = create_body()
    unsafe["HostConfig"]["Privileged"] = True

    status, _ = call(proxy, "POST", "/containers/create", json.dumps(unsafe).encode())

    assert status == 403
    assert docker.calls == []


def test_forwarded_requests_drop_client_headers(proxy: int, docker: FakeDocker) -> None:
    call(
        proxy,
        "POST",
        "/containers/create",
        json.dumps(create_body()).encode(),
        {"X-Registry-Auth": "stolen"},
    )

    assert "X-Registry-Auth" not in docker.calls[0][2]


def test_forwarded_create_body_is_the_validated_one(proxy: int, docker: FakeDocker) -> None:
    create(proxy)

    assert json.loads(docker.calls[0][3]) == create_body()


def test_duplicate_json_keys_are_rejected(proxy: int, docker: FakeDocker) -> None:
    body = json.dumps(create_body())[:-1] + ', "Image": "evil"}'

    status, _ = call(proxy, "POST", "/containers/create", body.encode())

    assert status == 403
    assert docker.calls == []


@pytest.mark.parametrize("body", [b"not json", b"[" * 60_000])
def test_invalid_json_is_rejected(proxy: int, docker: FakeDocker, body: bytes) -> None:
    status, _ = call(proxy, "POST", "/containers/create", body)

    assert status == 403
    assert docker.calls == []


def test_oversized_create_body_is_rejected_unread(proxy: int, docker: FakeDocker) -> None:
    status, _ = call(
        proxy, "POST", "/containers/create", b"x", {"Content-Length": str(10 * 1024 * 1024)}
    )

    assert status == 403
    assert docker.calls == []


def test_chunked_requests_are_rejected(proxy: int, docker: FakeDocker) -> None:
    status, _ = call(proxy, "POST", "/containers/create", b"", {"Transfer-Encoding": "chunked"})

    assert status == 403
    assert docker.calls == []


def test_body_on_a_bodiless_call_is_rejected(proxy: int, docker: FakeDocker) -> None:
    create(proxy)

    status, _ = call(proxy, "POST", f"/containers/{CREATED}/start", b"{}")

    assert status == 403
    assert len(docker.calls) == 1


@pytest.mark.parametrize("method", ["PUT", "HEAD", "PATCH", "OPTIONS"])
def test_methods_other_than_get_post_delete_are_denied(
    proxy: int, docker: FakeDocker, method: str
) -> None:
    status, _ = call(proxy, method, "/info")

    assert status == 403
    assert docker.calls == []


# GET is allowed for the runtime-info call only (ADR 0023); every other read stays denied,
# including reads on a container the proxy created itself.
@pytest.mark.parametrize(
    "target",
    [
        "/containers/json",
        "/_ping",
        "/version",
        "/images/json",
        f"/containers/{CREATED}/json",
        "/info/",
    ],
)
def test_get_is_denied_on_every_path_except_info(
    proxy: int, docker: FakeDocker, target: str
) -> None:
    create(proxy)

    status, _ = call(proxy, "GET", target)

    assert status == 403
    assert [method for method, *_ in docker.calls] == ["POST"]


def test_exec_is_denied(proxy: int, docker: FakeDocker) -> None:
    status, _ = call(proxy, "POST", f"/containers/{FOREIGN}/exec")

    assert status == 403
    assert docker.calls == []


@pytest.mark.parametrize(
    ("method", "suffix"),
    [
        ("POST", "/start"),
        ("POST", "/wait"),
        ("POST", "/attach?stream=1&stdout=1"),
        ("POST", "/kill?signal=SIGKILL"),
        ("DELETE", "?force=1"),
    ],
)
def test_containers_the_proxy_did_not_create_are_denied(
    proxy: int, docker: FakeDocker, method: str, suffix: str
) -> None:
    status, _ = call(proxy, method, f"/containers/{FOREIGN}{suffix}")

    assert status == 403
    assert docker.calls == []


def test_own_container_can_be_started_waited_killed_and_removed(
    proxy: int, docker: FakeDocker
) -> None:
    create(proxy)

    assert call(proxy, "POST", f"/containers/{CREATED}/start")[0] == 204
    assert call(proxy, "POST", f"/containers/{CREATED}/wait?condition=not-running")[0] == 200
    assert call(proxy, "POST", f"/containers/{CREATED}/kill?signal=SIGKILL")[0] == 204
    assert call(proxy, "DELETE", f"/containers/{CREATED}?force=1")[0] == 204


def test_removed_container_is_forgotten(proxy: int, docker: FakeDocker) -> None:
    create(proxy)
    call(proxy, "DELETE", f"/containers/{CREATED}")

    status, _ = call(proxy, "POST", f"/containers/{CREATED}/start")

    assert status == 403


@pytest.mark.parametrize("remove_status", [304, 400, 403, 409, 500])
def test_failed_removal_retains_ownership_and_capacity(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch, remove_status: int
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    create(proxy)
    docker.remove_status = remove_status

    assert call(proxy, "DELETE", f"/containers/{CREATED}")[0] == remove_status

    assert create(proxy)[0] == 429
    assert call(proxy, "POST", f"/containers/{CREATED}/kill")[0] == 204
    assert call(proxy, "POST", f"/containers/{CREATED}/wait")[0] == 200
    docker.remove_status = 204
    assert call(proxy, "DELETE", f"/containers/{CREATED}?force=1")[0] == 204
    assert create(proxy)[0] == 201


def test_missing_container_removal_releases_capacity(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    create(proxy)
    docker.remove_status = 404

    assert call(proxy, "DELETE", f"/containers/{CREATED}")[0] == 404

    assert call(proxy, "POST", f"/containers/{CREATED}/start")[0] == 403
    assert create(proxy)[0] == 201


def test_removed_wait_releases_ownership_and_capacity(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    create(proxy)

    assert call(proxy, "POST", f"/containers/{CREATED}/wait?condition=removed")[0] == 200

    assert call(proxy, "POST", f"/containers/{CREATED}/start")[0] == 403
    assert create(proxy)[0] == 201


@pytest.mark.parametrize(
    ("query", "status", "body"),
    [
        ("", 200, b'{"StatusCode": 0}'),
        ("?condition=not-running", 200, b'{"StatusCode": 0}'),
        ("?condition=next-exit", 200, b'{"StatusCode": 0}'),
        ("?condition=removed", 500, b"{}"),
        ("?condition=removed", 200, b'{"Error": {"Message": "wait failed"}}'),
        ("?condition=removed", 200, b"not json"),
    ],
)
def test_wait_without_confirmed_removal_retains_ownership(
    *,
    proxy: int,
    docker: FakeDocker,
    monkeypatch: pytest.MonkeyPatch,
    query: str,
    status: int,
    body: bytes,
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    create(proxy)
    docker.wait_status, docker.wait_body = status, body

    assert call(proxy, "POST", f"/containers/{CREATED}/wait{query}")[0] == status

    assert create(proxy)[0] == 429
    assert call(proxy, "POST", f"/containers/{CREATED}/kill")[0] == 204


def test_attach_passes_the_raw_output_stream_through(proxy: int, docker: FakeDocker) -> None:
    create(proxy)

    connection = http.client.HTTPConnection("127.0.0.1", proxy, timeout=5)
    connection.connect()
    assert connection.sock is not None
    request = (
        f"POST /containers/{CREATED}/attach?stream=1&stdout=1 HTTP/1.1\r\n"
        "Host: proxy\r\nConnection: close\r\n\r\n"
    )
    connection.sock.sendall(request.encode())
    received = b""
    while chunk := connection.sock.recv(4096):
        received += chunk
    connection.close()

    assert received.startswith(b"HTTP/1.1 101")
    assert received.endswith(b"tool-output")
    upstream = docker.calls[-1][2]
    assert upstream["Upgrade"] == "tcp"


def frame(stream: int, payload: bytes) -> bytes:
    """One Docker raw-stream frame: stream id (1 stdout, 2 stderr), 3 zero bytes, size, payload."""
    return struct.pack(">BxxxI", stream, len(payload)) + payload


def attach(port: int) -> socket.socket:
    """Open the attach stream through the proxy and return it with the response head consumed."""
    stream = socket.create_connection(("127.0.0.1", port), timeout=5)
    request = (
        f"POST /containers/{CREATED}/attach?stream=1&stdout=1 HTTP/1.1\r\n"
        "Host: proxy\r\nConnection: close\r\n\r\n"
    )
    stream.sendall(request.encode())
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        head += stream.recv(1)
    assert head.startswith(b"HTTP/1.1 101")
    return stream


def read_to_close(stream: socket.socket) -> bytes:
    received = b""
    while chunk := stream.recv(4096):
        received += chunk
    return received


def test_attach_relays_scripted_frames_split_across_writes(proxy: int, docker: FakeDocker) -> None:
    stdout = frame(1, b"hello world")
    stderr = frame(2, b"warning")
    docker.run = FakeRun(chunks=[stdout[:3], stdout[3:10], stdout[10:], stderr])
    create(proxy)
    stream = attach(proxy)

    assert call(proxy, "POST", f"/containers/{CREATED}/start")[0] == 204
    received = read_to_close(stream)
    stream.close()

    assert received == stdout + stderr


def test_attach_sends_nothing_before_start(proxy: int, docker: FakeDocker) -> None:
    docker.run = FakeRun(chunks=[frame(1, b"early")])
    create(proxy)
    stream = attach(proxy)
    stream.settimeout(0.3)

    with pytest.raises(TimeoutError):
        stream.recv(1)
    assert not docker.run.started.is_set()
    stream.settimeout(5)
    assert call(proxy, "POST", f"/containers/{CREATED}/start")[0] == 204
    assert read_to_close(stream) == frame(1, b"early")
    stream.close()


def test_kill_ends_a_held_open_attach_and_removed_wait_reports_it(
    proxy: int, docker: FakeDocker
) -> None:
    docker.run = FakeRun(chunks=[frame(1, b"partial")], hold_open=True)
    create(proxy)
    stream = attach(proxy)
    assert call(proxy, "POST", f"/containers/{CREATED}/start")[0] == 204
    assert docker.run.started.wait(5)

    assert call(proxy, "POST", f"/containers/{CREATED}/kill?signal=SIGKILL")[0] == 204
    received = read_to_close(stream)
    stream.close()
    status, body = call(proxy, "POST", f"/containers/{CREATED}/wait?condition=removed")

    assert received == frame(1, b"partial")
    assert (status, json.loads(body)) == (200, {"StatusCode": 137})
    assert call(proxy, "POST", f"/containers/{CREATED}/start")[0] == 403


def test_creates_stop_when_too_many_containers_are_tracked(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    assert MAX_TRACKED_CONTAINERS > 1
    create(proxy)

    status, _ = create(proxy)

    assert status == 429
    assert len(docker.calls) == 1


def test_inflight_create_reserves_capacity_before_docker_replies(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    docker.create_entered = threading.Event()
    docker.create_release = threading.Event()
    with ThreadPoolExecutor(max_workers=9) as pool:
        first = pool.submit(create, proxy)
        try:
            assert docker.create_entered.wait(2)
            competitors = [pool.submit(create, proxy) for _ in range(8)]
            _, pending = wait(competitors, timeout=2)
            assert not pending, "Excess creates reached Docker instead of being rejected"
            assert [future.result()[0] for future in competitors] == [429] * 8
            assert len(docker.calls) == 1
        finally:
            docker.create_release.set()
        assert first.result()[0] == 201
    assert create(proxy)[0] == 429
    assert call(proxy, "DELETE", f"/containers/{CREATED}")[0] == 204
    assert create(proxy)[0] == 201


@pytest.mark.parametrize("failure", ["rejected", "invalid-id", "unavailable"])
def test_failed_create_releases_reserved_capacity(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    socket_path = Path(docker.server_address)  # type: ignore[arg-type]
    backup = socket_path.with_suffix(".backup")
    if failure == "rejected":
        docker.create_status = 500
    elif failure == "invalid-id":
        docker.next_id = "not-a-container-id"
    else:
        socket_path.rename(backup)
    try:
        assert create(proxy)[0] == (500 if failure == "rejected" else 502)
    finally:
        if failure == "unavailable":
            backup.rename(socket_path)
        docker.create_status = 201
        docker.next_id = CREATED

    assert create(proxy)[0] == 201
    assert create(proxy)[0] == 429


@pytest.mark.parametrize("remove_status", [404, 409, 500])
def test_uncertain_create_retains_capacity_until_named_cleanup_succeeds(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch, remove_status: int
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    docker.drop_create_reply = True
    docker.remove_status = remove_status

    assert create(proxy)[0] == 502
    assert create(proxy)[0] == 429
    assert sum(method == "POST" for method, _, _, _ in docker.calls) == 1

    docker.remove_status = 204
    docker.drop_create_reply = False
    assert create(proxy)[0] == 201
    create_target = docker.calls[0][1]
    name = create_target.split("?name=", 1)[1]
    assert name.startswith("attacksurf-")
    assert ("DELETE", f"/containers/{name}?force=1") == docker.calls[1][:2]


def test_uncertain_create_keeps_capacity_when_cleanup_cannot_reach_docker(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    docker.drop_create_reply = True
    docker.drop_remove_reply = True

    assert create(proxy)[0] == 502
    assert create(proxy)[0] == 429

    docker.drop_create_reply = False
    docker.drop_remove_reply = False
    assert create(proxy)[0] == 201


def test_create_reply_without_a_valid_id_is_not_trusted(proxy: int, docker: FakeDocker) -> None:
    docker.next_id = "not-a-container-id"

    status, _ = create(proxy)

    assert status == 502
    assert call(proxy, "POST", "/containers/not-a-container-id/start")[0] == 403


def test_unreachable_docker_on_a_container_call_keeps_ownership(
    proxy: int, docker: FakeDocker
) -> None:
    create(proxy)
    socket_path = Path(docker.server_address)  # type: ignore[arg-type]
    backup = socket_path.with_suffix(".backup")
    socket_path.rename(backup)
    try:
        status, body = call(proxy, "POST", f"/containers/{CREATED}/start")
    finally:
        backup.rename(socket_path)

    assert status == 502
    assert json.loads(body) == {"message": "Docker is unavailable."}
    assert call(proxy, "POST", f"/containers/{CREATED}/start")[0] == 204


def test_unreachable_docker_is_a_gateway_error(proxy: int, docker: FakeDocker) -> None:
    Path(docker.server_address).unlink()  # type: ignore[arg-type]

    status, _ = create(proxy)

    assert status == 502


def info_reply(**changes: Any) -> bytes:
    return json.dumps({**DOCKER_INFO, **changes}).encode()


def info_of_size(size: int) -> bytes:
    """A valid info reply padded through its labels to exactly `size` bytes."""
    note = "com.attacksurf.maintenance=sun-02:00-04:00-utc;"
    base = len(info_reply(Labels=[""]))
    padding = (note * (size // len(note) + 1))[: size - base]
    body = info_reply(Labels=[padding])
    assert len(body) == size
    return body


def info_failures(logs: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [entry for entry in logs if entry["event"] == "sandbox_proxy_info_failed"]


# Happy path: the launcher learns which runtimes exist, and nothing else about the host.
def test_info_returns_only_the_sorted_runtime_names(proxy: int, docker: FakeDocker) -> None:
    status, body = call(proxy, "GET", "/info")

    assert status == 200
    assert json.loads(body) == {"Runtimes": ["io.containerd.runc.v2", "runc", "runsc"]}


def test_info_never_relays_host_details_from_docker(proxy: int, docker: FakeDocker) -> None:
    _, body = call(proxy, "GET", "/info")

    assert not [detail for detail in HOST_DETAILS if detail in body.decode()]


def test_versioned_info_is_forwarded_to_the_same_versioned_path(
    proxy: int, docker: FakeDocker
) -> None:
    status, _ = call(proxy, "GET", "/v1.47/info")

    assert status == 200
    assert docker.calls[0][:2] == ("GET", "/v1.47/info")


def test_info_forwards_no_client_headers(proxy: int, docker: FakeDocker) -> None:
    call(
        proxy,
        "GET",
        "/info",
        headers={
            "X-Registry-Auth": "stolen-registry-login",
            "Cookie": "attacksurf_session=stolen-session",
        },
    )

    forwarded = {name.lower() for name in docker.calls[0][2]}
    assert not forwarded & {"x-registry-auth", "cookie"}


# Boundaries: no runtimes, a single runtime, and the info reply size limit.
def test_info_with_no_registered_runtimes_returns_an_empty_list(
    proxy: int, docker: FakeDocker
) -> None:
    docker.info_body = info_reply(Runtimes={})

    status, body = call(proxy, "GET", "/info")

    assert status == 200
    assert json.loads(body) == {"Runtimes": []}


def test_info_with_only_runsc_registered_returns_just_runsc(proxy: int, docker: FakeDocker) -> None:
    docker.info_body = info_reply(Runtimes={"runsc": {"path": "/usr/local/bin/runsc"}})

    _, body = call(proxy, "GET", "/info")

    assert json.loads(body) == {"Runtimes": ["runsc"]}


def test_info_reply_exactly_at_the_size_limit_is_accepted(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_DOCKER_INFO_BYTES", 4096)
    docker.info_body = info_of_size(4096)

    status, _ = call(proxy, "GET", "/info")

    assert status == 200


def test_info_reply_one_byte_over_the_size_limit_is_refused(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_DOCKER_INFO_BYTES", 4096)
    docker.info_body = info_of_size(4097)

    status, body = call(proxy, "GET", "/info")

    assert status == 502
    assert json.loads(body) == UNAVAILABLE


def test_info_reply_larger_than_the_general_reply_cap_is_accepted(
    proxy: int, docker: FakeDocker
) -> None:
    docker.info_body = info_of_size(MAX_DOCKER_REPLY_BYTES + 100 * 1024)

    status, body = call(proxy, "GET", "/info")

    assert status == 200
    assert "runsc" in json.loads(body)["Runtimes"]


# Invalid client requests on the info path are refused before anything reaches Docker.
def test_info_with_query_options_is_denied_before_docker(proxy: int, docker: FakeDocker) -> None:
    status, _ = call(proxy, "GET", "/info?format=json")

    assert status == 403
    assert docker.calls == []


def test_info_with_a_request_body_is_rejected(proxy: int, docker: FakeDocker) -> None:
    status, _ = call(proxy, "GET", "/info", b'{"verbose": true}')

    assert status == 403
    assert docker.calls == []


def test_chunked_info_request_is_rejected(proxy: int, docker: FakeDocker) -> None:
    status, _ = call(proxy, "GET", "/info", b"", {"Transfer-Encoding": "chunked"})

    assert status == 403
    assert docker.calls == []


# Docker fails to answer: the launcher gets a generic 502, and the operator gets a logged
# reason (status code only) that never repeats the daemon's reply.
@pytest.mark.parametrize("docker_status", [404, 500, 503])
def test_docker_error_status_on_info_is_a_gateway_error(
    proxy: int, docker: FakeDocker, docker_status: int
) -> None:
    docker.info_status = docker_status
    docker.info_body = b'{"message": "page not found"}'

    with capture_logs() as logs:
        status, body = call(proxy, "GET", "/info")

    assert status == 502
    assert json.loads(body) == UNAVAILABLE
    assert info_failures(logs) == [
        {
            "event": "sandbox_proxy_info_failed",
            "log_level": "warning",
            "reason": "docker_status",
            "status": docker_status,
        }
    ]


@pytest.mark.parametrize(
    "reply",
    [
        b"<html><body><h1>502 Bad Gateway</h1></body></html>",
        b"",
        b"[]",
        b'{"Runtimes": null}',
        b'{"Runtimes": ["runsc"]}',
        json.dumps(DOCKER_INFO).encode()[:200],
    ],
    ids=["html-page", "empty", "json-array", "null-runtimes", "runtimes-list", "cut-off"],
)
def test_malformed_info_reply_is_a_gateway_error(
    proxy: int, docker: FakeDocker, reply: bytes
) -> None:
    docker.info_body = reply

    with capture_logs() as logs:
        status, body = call(proxy, "GET", "/info")

    assert status == 502
    assert json.loads(body) == UNAVAILABLE
    assert [entry["reason"] for entry in info_failures(logs)] == ["invalid_reply"]


def test_unreachable_docker_on_info_is_a_gateway_error(proxy: int, docker: FakeDocker) -> None:
    Path(docker.server_address).unlink()  # type: ignore[arg-type]

    with capture_logs() as logs:
        status, body = call(proxy, "GET", "/info")

    assert status == 502
    assert json.loads(body) == UNAVAILABLE
    assert [entry["reason"] for entry in info_failures(logs)] == ["docker_unavailable"]


def test_docker_hanging_up_on_info_is_a_gateway_error(proxy: int, docker: FakeDocker) -> None:
    docker.drop_info_reply = True

    with capture_logs() as logs:
        status, _ = call(proxy, "GET", "/info")

    assert status == 502
    assert [entry["reason"] for entry in info_failures(logs)] == ["docker_unavailable"]


def test_info_failure_logs_never_include_the_daemon_reply(proxy: int, docker: FakeDocker) -> None:
    docker.info_status = 500
    docker.info_body = (
        b'{"message": "error opening /var/lib/docker/runtimes/runsc on vps-fra-01: '
        b'permission denied"}'
    )

    with capture_logs() as logs:
        call(proxy, "GET", "/info")

    assert not [detail for detail in HOST_DETAILS if detail in repr(logs)]


# Caching and concurrency: one daemon call serves many requests, failures are never kept,
# and a slow info call never holds up container work.
def test_repeated_info_calls_within_the_cache_window_reach_docker_once(
    proxy: int, docker: FakeDocker
) -> None:
    replies = [call(proxy, "GET", "/info") for _ in range(3)]

    assert [status for status, _ in replies] == [200, 200, 200]
    assert len(docker.calls) == 1


def test_info_is_fetched_again_after_the_cache_window_expires(
    proxy: int, docker: FakeDocker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.RUNTIMES_CACHE_SECONDS", 0)
    docker.info_body = info_reply(Runtimes={"runc": {"path": "runc"}})
    assert json.loads(call(proxy, "GET", "/info")[1]) == {"Runtimes": ["runc"]}
    docker.info_body = info_reply()  # the operator registers gVisor and restarts Docker

    _, body = call(proxy, "GET", "/info")

    assert "runsc" in json.loads(body)["Runtimes"]
    assert len(docker.calls) == 2


def test_failed_info_is_not_cached_so_a_repaired_daemon_is_seen_next_time(
    proxy: int, docker: FakeDocker
) -> None:
    docker.info_status = 500
    assert call(proxy, "GET", "/info")[0] == 502
    docker.info_status = 200

    status, _ = call(proxy, "GET", "/info")

    assert status == 200
    assert len(docker.calls) == 2


def test_cached_runtimes_are_served_while_docker_briefly_fails(
    proxy: int, docker: FakeDocker
) -> None:
    assert call(proxy, "GET", "/info")[0] == 200
    docker.info_status = 503

    status, body = call(proxy, "GET", "/info")

    assert status == 200
    assert "runsc" in json.loads(body)["Runtimes"]
    assert len(docker.calls) == 1


def test_concurrent_info_requests_share_a_single_docker_call(
    proxy: int, docker: FakeDocker
) -> None:
    docker.info_entered = threading.Event()
    docker.info_release = threading.Event()
    with ThreadPoolExecutor(max_workers=9) as pool:
        first = pool.submit(call, proxy, "GET", "/info")
        try:
            assert docker.info_entered.wait(2)
            waiting = [pool.submit(call, proxy, "GET", "/info") for _ in range(8)]
            _, pending = wait(waiting, timeout=0.3)
            assert len(pending) == 8, "Requests were answered before Docker replied"
        finally:
            docker.info_release.set()
        replies = [first.result(), *(future.result() for future in waiting)]

    assert [status for status, _ in replies] == [200] * 9
    assert len({body for _, body in replies}) == 1
    assert len(docker.calls) == 1


def test_slow_info_call_does_not_block_container_creation(proxy: int, docker: FakeDocker) -> None:
    docker.info_entered = threading.Event()
    docker.info_release = threading.Event()
    with ThreadPoolExecutor(max_workers=1) as pool:
        info = pool.submit(call, proxy, "GET", "/info")
        try:
            assert docker.info_entered.wait(2)

            status, _ = create(proxy)

            assert status == 201
            assert not info.done()
        finally:
            docker.info_release.set()
        assert info.result()[0] == 200


# --- Restart reconciliation, deadline kills, and reaping (#213) ----------------------------------


def _policy() -> SandboxPolicy:
    return SandboxPolicy(
        images=frozenset({IMAGE}),
        runtimes=frozenset({"runsc"}),
        artifact_root=PurePosixPath("/srv/artifacts"),
        osv_image=None,
    )


def test_proxy_restart_removes_running_sandbox_stray_and_leaves_app_containers_alone(
    docker: FakeDocker, tmp_path: Path
) -> None:
    state_file = tmp_path / "proxy-state.json"
    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=state_file,
            sweep_interval=0,
        )
    ) as srv1:
        status, body = create(srv1.server_address[1])
        assert status == 201
        cid = json.loads(body)["Id"]
        assert call(srv1.server_address[1], "POST", f"/containers/{cid}/start")[0] == 204
    # Simulate an unrelated app container in the persisted file alongside the tracked one:
    # load_state refuses non-proxy names and restart never deletes `attacksurf-web-1`.
    raw = json.loads(state_file.read_text())
    raw["strays"] = ["attacksurf-web-1"]
    state_file.write_text(json.dumps(raw))
    docker.calls.clear()

    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=state_file,
            sweep_interval=0,
        )
    ) as srv2:
        assert srv2.containers.strays() == ()
        assert call(srv2.server_address[1], "POST", f"/containers/{cid}/kill")[0] == 403

    deletes = [target for method, target, _, _ in docker.calls if method == "DELETE"]
    assert deletes == [f"/containers/{cid}?force=1"]
    assert all("attacksurf-web-1" not in target for target in deletes)


def test_proxy_restart_retries_stray_removal_on_periodic_sweep(
    docker: FakeDocker, tmp_path: Path
) -> None:
    state_file = tmp_path / "proxy-state.json"
    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=state_file,
            sweep_interval=0,
        )
    ) as srv1:
        assert create(srv1.server_address[1])[0] == 201

    docker.remove_status = 500
    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=state_file,
            sweep_interval=0.02,
        )
    ) as srv2:
        assert srv2.containers.strays() == (CREATED,)
        docker.remove_status = 204
        deadline = threading.Event()
        while srv2.containers.strays() and not deadline.is_set():
            deadline.wait(0.02)
        assert srv2.containers.strays() == ()


def test_sweeper_kills_hung_container_past_max_age_without_launcher_calls(
    docker: FakeDocker, tmp_path: Path
) -> None:
    now = [1000.0]
    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=tmp_path / "state.json",
            sweep_interval=0,
            max_container_age=10.0,
            clock=lambda: now[0],
        )
    ) as srv:
        assert create(srv.server_address[1])[0] == 201
        assert call(srv.server_address[1], "POST", f"/containers/{CREATED}/start")[0] == 204
        docker.calls.clear()

        now[0] = 1011.0
        srv.sweep_once()

        assert len(srv.containers) == 0
        assert ("DELETE", f"/containers/{CREATED}?force=1") in [
            (m, t) for m, t, _, _ in docker.calls
        ]


def test_sweeper_removes_unstarted_container_past_grace_period(
    docker: FakeDocker, tmp_path: Path
) -> None:
    now = [2000.0]
    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=tmp_path / "state.json",
            sweep_interval=0,
            max_container_age=900.0,
            unstarted_grace=5.0,
            clock=lambda: now[0],
        )
    ) as srv:
        assert create(srv.server_address[1])[0] == 201
        docker.calls.clear()

        now[0] = 2006.0
        srv.sweep_once()

        assert len(srv.containers) == 0
        assert ("DELETE", f"/containers/{CREATED}?force=1") in [
            (m, t) for m, t, _, _ in docker.calls
        ]


def test_sweeper_reaps_auto_removed_container_and_releases_table_slot(
    docker: FakeDocker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("attacksurf.sandbox_proxy.server.MAX_TRACKED_CONTAINERS", 1)
    now = [3000.0]
    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=tmp_path / "state.json",
            sweep_interval=0,
            clock=lambda: now[0],
        )
    ) as srv:
        assert create(srv.server_address[1])[0] == 201
        assert call(srv.server_address[1], "POST", f"/containers/{CREATED}/start")[0] == 204
        assert create(srv.server_address[1])[0] == 429

        # Container exited and AutoRemove deleted it without the launcher calling wait/remove.
        docker.containers_info[CREATED] = (404, b'{"message": "No such container"}')
        srv.sweep_once()

        assert len(srv.containers) == 0
        assert create(srv.server_address[1])[0] == 201


def test_sweeper_removes_exited_container_when_still_present(
    docker: FakeDocker, tmp_path: Path
) -> None:
    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            sweep_interval=0,
        )
    ) as srv:
        assert create(srv.server_address[1])[0] == 201
        assert call(srv.server_address[1], "POST", f"/containers/{CREATED}/start")[0] == 204
        docker.calls.clear()
        docker.containers_info[CREATED] = (
            200,
            b'{"State": {"Status": "exited", "Running": false}}',
        )

        srv.sweep_once()

        assert len(srv.containers) == 0
        assert [c[:2] for c in docker.calls] == [
            ("GET", f"/containers/{CREATED}/json"),
            ("DELETE", f"/containers/{CREATED}?force=1"),
        ]


def test_client_cannot_call_container_inspect_json(proxy: int, docker: FakeDocker) -> None:
    create(proxy)
    docker.calls.clear()

    status, _ = call(proxy, "GET", f"/containers/{CREATED}/json")

    assert status == 403
    assert docker.calls == []


def test_proxy_restart_retains_pending_create_names_after_startup_404_until_deadline(
    docker: FakeDocker, tmp_path: Path
) -> None:
    state_file = tmp_path / "proxy-state.json"
    pending_name = "attacksurf-" + "a" * 32
    now = [1000.0]
    deadline = 1500.0
    state_file.write_text(
        json.dumps(
            {
                "version": 1,
                "containers": {},
                "pending": {pending_name: deadline},
                "strays": [],
            }
        )
    )
    docker.remove_status = 404

    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=state_file,
            sweep_interval=0,
            clock=lambda: now[0],
        )
    ) as srv:
        # Startup DELETE returned 404 before deadline: name and original deadline must remain
        # tracked in case the in-flight Docker create finishes later.
        assert srv.containers.unresolved_with_deadlines() == ((pending_name, deadline),)
        assert json.loads(state_file.read_text())["pending"] == {pending_name: deadline}

        # Once Docker finishes creating it and returns 204, the next sweep deletes and forgets it.
        docker.calls.clear()
        docker.remove_status = 204
        srv.sweep_once()

        assert srv.containers.unresolved_with_deadlines() == ()
        assert json.loads(state_file.read_text())["pending"] == {}
        assert ("DELETE", f"/containers/{pending_name}?force=1") in [
            (m, t) for m, t, _, _ in docker.calls
        ]


def test_proxy_restart_releases_pending_create_after_preserved_deadline_on_404(
    docker: FakeDocker, tmp_path: Path
) -> None:
    state_file = tmp_path / "proxy-state.json"
    pending_name = "attacksurf-" + "b" * 32
    now = [1000.0]
    deadline = 1100.0
    state_file.write_text(
        json.dumps(
            {
                "version": 1,
                "containers": {},
                "pending": {pending_name: deadline},
                "strays": [],
            }
        )
    )
    docker.remove_status = 404

    with serving(
        make_server(
            "127.0.0.1",
            0,
            _policy(),
            str(docker.server_address),
            state_path=state_file,
            sweep_interval=0,
            clock=lambda: now[0],
        )
    ) as srv:
        assert srv.containers.unresolved_with_deadlines() == ((pending_name, deadline),)

        now[0] = 1100.0
        srv.sweep_once()

        assert srv.containers.unresolved_with_deadlines() == ()
        assert json.loads(state_file.read_text())["pending"] == {}
