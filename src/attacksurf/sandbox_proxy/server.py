"""HTTP front for the Docker socket: validates each request and forwards a canonical copy."""

import http.client
import json
import re
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, NoReturn
from uuid import uuid4

import structlog

from attacksurf.sandbox_proxy.policy import (
    PolicyViolation,
    Route,
    SandboxPolicy,
    classify_request,
    validate_create,
)
from attacksurf.sandbox_proxy.state import ProxyStateSnapshot, load_state, save_state

MAX_CREATE_BODY_BYTES = 64 * 1024
MAX_DOCKER_REPLY_BYTES = 1024 * 1024
# Docker's info carries host labels, plugins and registry settings; only runtime names leave.
MAX_DOCKER_INFO_BYTES = 8 * 1024 * 1024
RUNTIMES_CACHE_SECONDS = 60
MAX_TRACKED_CONTAINERS = 256
CLIENT_TIMEOUT_SECONDS = 30
DOCKER_TIMEOUT_SECONDS = 30
# Above any sandbox wall-time limit: wait and attach stay open for a whole run.
RUN_TIMEOUT_SECONDS = 900
SWEEP_INTERVAL_SECONDS = 30.0
UNSTARTED_GRACE_SECONDS = 60.0

_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")

log = structlog.get_logger(__name__)


@dataclass
class _ContainerRecord:
    created_at: float
    deadline: float
    started: bool = False


class _TrackedContainers:
    """IDs this proxy created. ADR 0016 forbids acting on any other container."""

    def __init__(
        self,
        *,
        state_path: Path | None = None,
        max_age: float = RUN_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._state_path = state_path
        self._max_age = max_age
        self._clock = clock
        self._ids: dict[str, _ContainerRecord] = {}
        self._pending: dict[str, float] = {}
        self._uncertain: set[str] = set()
        self._strays: set[str] = set()
        self._lock = threading.Lock()
        if state_path is not None:
            previous = load_state(state_path)
            self._strays.update(previous.strays)
            self._strays.update(previous.containers)
            self._pending.update(previous.pending)
            self._uncertain.update(previous.pending)
            if previous.containers:
                self._persist_locked()

    def _persist_locked(self) -> None:
        if self._state_path is None:
            return
        save_state(
            self._state_path,
            ProxyStateSnapshot(
                containers={cid: (rec.created_at, rec.deadline) for cid, rec in self._ids.items()},
                pending=dict(self._pending),
                strays=frozenset(self._strays),
            ),
        )

    def reserve(self, name: str) -> bool:
        with self._lock:
            if len(self._ids) + len(self._pending) >= MAX_TRACKED_CONTAINERS:
                return False
            self._pending[name] = self._clock() + self._max_age
            self._persist_locked()
            return True

    def release(self, name: str) -> None:
        with self._lock:
            removed = name in self._pending or name in self._uncertain
            self._pending.pop(name, None)
            self._uncertain.discard(name)
            if removed:
                self._persist_locked()

    def uncertain(self, name: str) -> None:
        with self._lock:
            self._uncertain.add(name)

    def unresolved(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._uncertain)

    def unresolved_with_deadlines(self) -> tuple[tuple[str, float], ...]:
        with self._lock:
            return tuple((name, self._pending.get(name, 0.0)) for name in tuple(self._uncertain))

    def add(self, container_id: str) -> None:
        with self._lock:
            now = self._clock()
            self._ids[container_id] = _ContainerRecord(created_at=now, deadline=now + self._max_age)
            self._persist_locked()

    def mark_started(self, container_id: str) -> None:
        with self._lock:
            record = self._ids.get(container_id)
            if record is not None:
                record.started = True

    def discard(self, container_id: str) -> None:
        with self._lock:
            if self._ids.pop(container_id, None) is not None:
                self._persist_locked()

    def strays(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._strays)

    def drop_stray(self, ref: str) -> None:
        with self._lock:
            if ref in self._strays:
                self._strays.discard(ref)
                self._persist_locked()

    def tracked(self) -> tuple[tuple[str, _ContainerRecord], ...]:
        with self._lock:
            return tuple(
                (
                    cid,
                    _ContainerRecord(rec.created_at, rec.deadline, rec.started),
                )
                for cid, rec in self._ids.items()
            )

    def __len__(self) -> int:
        with self._lock:
            return len(self._ids)

    def __contains__(self, container_id: str) -> bool:
        with self._lock:
            return container_id in self._ids


class _RuntimeCache:
    """Registered runtime names, so a looping client can't make the daemon rebuild its info.

    One fetch at a time under the lock; only successes are kept, so a fixed daemon is seen
    on the next request.
    """

    def __init__(self) -> None:
        self._names: list[str] | None = None
        self._expires = 0.0
        self._lock = threading.Lock()

    def get(self, fetch: Callable[[], list[str] | None]) -> list[str] | None:
        with self._lock:
            now = time.monotonic()
            if self._names is None or now >= self._expires:
                names = fetch()
                if names is None:
                    return None
                self._names, self._expires = names, now + RUNTIMES_CACHE_SECONDS
            return self._names


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        policy: SandboxPolicy,
        docker_socket: str,
        *,
        state_path: Path | None = None,
        sweep_interval: float = SWEEP_INTERVAL_SECONDS,
        max_container_age: float = RUN_TIMEOUT_SECONDS,
        unstarted_grace: float = UNSTARTED_GRACE_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(address, _ProxyHandler)
        self.policy = policy
        self.docker_socket = docker_socket
        self._unstarted_grace = unstarted_grace
        self._clock = clock
        self._sweep_lock = threading.Lock()
        self._stop_sweep = threading.Event()
        self.containers = _TrackedContainers(
            state_path=state_path, max_age=max_container_age, clock=clock
        )
        self.runtimes = _RuntimeCache()
        self.sweep_once()
        self._sweeper: threading.Thread | None = None
        if sweep_interval > 0:
            self._sweeper = threading.Thread(
                target=self._sweep_loop,
                args=(sweep_interval,),
                name="sandbox-proxy-sweeper",
                daemon=True,
            )
            self._sweeper.start()

    def _sweep_loop(self, interval: float) -> None:
        while not self._stop_sweep.wait(interval):
            self.sweep_once()

    def server_close(self) -> None:
        self._stop_sweep.set()
        if self._sweeper is not None and self._sweeper.is_alive():
            self._sweeper.join(timeout=2.0)
        super().server_close()

    def sweep_once(self) -> None:
        """Remove strays from prior runs, kill hung sandboxes, and reap auto-removed ones."""
        with self._sweep_lock:
            now = self._clock()
            self._sweep_strays()
            self._sweep_unresolved(now)
            self._sweep_tracked(now)

    def _force_delete(self, ref: str) -> int | None:
        try:
            status, _ = _docker_call(
                self.docker_socket,
                "DELETE",
                f"/containers/{ref}?force=1",
                timeout=DOCKER_TIMEOUT_SECONDS,
                body=b"",
            )
            return status
        except _DockerUnavailable:
            return None

    def _sweep_strays(self) -> None:
        for ref in self.containers.strays():
            status = self._force_delete(ref)
            if status is None:
                continue
            if (
                HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES
                or status == HTTPStatus.NOT_FOUND
            ):
                self.containers.drop_stray(ref)
                log.info("sandbox_proxy_stray_removed", ref=ref, status=status)

    def _sweep_unresolved(self, now: float) -> None:
        for name, deadline in self.containers.unresolved_with_deadlines():
            status = self._force_delete(name)
            if status is None:
                continue
            if HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES or (
                status == HTTPStatus.NOT_FOUND and now >= deadline
            ):
                self.containers.release(name)
                log.info("sandbox_proxy_unresolved_removed", name=name, status=status)

    def _sweep_tracked(self, now: float) -> None:
        for cid, rec in self.containers.tracked():
            if now >= rec.deadline or (
                not rec.started and now - rec.created_at >= self._unstarted_grace
            ):
                status = self._force_delete(cid)
                if status is not None and (
                    HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES
                    or status == HTTPStatus.NOT_FOUND
                ):
                    self.containers.discard(cid)
                    log.info("sandbox_proxy_expired_removed", container_id=cid, status=status)
                continue
            self._reap_finished(cid, rec, now)

    def _reap_finished(self, cid: str, rec: _ContainerRecord, now: float) -> None:
        try:
            status, reply = _docker_call(
                self.docker_socket,
                "GET",
                f"/containers/{cid}/json",
                timeout=DOCKER_TIMEOUT_SECONDS,
            )
        except _DockerUnavailable:
            return
        if status == HTTPStatus.NOT_FOUND:
            self.containers.discard(cid)
            log.info("sandbox_proxy_reaped_removed", container_id=cid, reason="missing")
            return
        if status != HTTPStatus.OK:
            return
        state = _inspect_state(reply)
        if state is None:
            return
        state_status, running = state
        stale_unstarted = state_status == "created" and (
            now - rec.created_at >= self._unstarted_grace
        )
        finished = state_status in {"exited", "dead"} and not running
        if not (finished or stale_unstarted):
            return
        del_status = self._force_delete(cid)
        if del_status is not None and (
            HTTPStatus.OK <= del_status < HTTPStatus.MULTIPLE_CHOICES
            or del_status == HTTPStatus.NOT_FOUND
        ):
            self.containers.discard(cid)
            log.info(
                "sandbox_proxy_reaped_removed",
                container_id=cid,
                reason="stale_unstarted" if stale_unstarted else "exited",
            )


def make_server(
    host: str,
    port: int,
    policy: SandboxPolicy,
    docker_socket: str,
    *,
    state_path: Path | None = None,
    sweep_interval: float = SWEEP_INTERVAL_SECONDS,
    max_container_age: float = RUN_TIMEOUT_SECONDS,
    unstarted_grace: float = UNSTARTED_GRACE_SECONDS,
    clock: Callable[[], float] = time.time,
) -> ProxyServer:
    return ProxyServer(
        (host, port),
        policy,
        docker_socket,
        state_path=state_path,
        sweep_interval=sweep_interval,
        max_container_age=max_container_age,
        unstarted_grace=unstarted_grace,
        clock=clock,
    )


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("docker", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


class _DockerUnavailable(Exception):
    """The daemon couldn't be reached or broke off; `sent` says whether a request may have
    reached it, which decides whether a create's outcome is uncertain."""

    def __init__(self, *, sent: bool) -> None:
        super().__init__("Docker is unavailable.")
        self.sent = sent


def _docker_call(
    docker_socket: str,
    method: str,
    target: str,
    *,
    timeout: float,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    limit: int = MAX_DOCKER_REPLY_BYTES,
) -> tuple[int, bytes]:
    """One non-streaming request to the daemon: status and at most `limit` reply bytes."""
    connection = _UnixConnection(docker_socket, timeout)
    sent = False
    try:
        connection.connect()
        sent = True
        connection.request(method, target, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read(limit)
    except (OSError, http.client.HTTPException):
        raise _DockerUnavailable(sent=sent) from None
    finally:
        connection.close()


def _created_id(reply: bytes) -> str | None:
    try:
        parsed = json.loads(reply)
    except ValueError:
        return None
    container_id = parsed.get("Id") if isinstance(parsed, dict) else None
    if isinstance(container_id, str) and _CONTAINER_ID.fullmatch(container_id):
        return container_id
    return None


def _wait_succeeded(reply: bytes) -> bool:
    try:
        parsed = json.loads(reply)
    except ValueError:
        return False
    return (
        isinstance(parsed, dict)
        and type(parsed.get("StatusCode")) is int
        and not parsed.get("Error")
    )


def _inspect_state(reply: bytes) -> tuple[str, bool] | None:
    try:
        parsed = json.loads(reply)
    except ValueError:
        return None
    state = parsed.get("State") if isinstance(parsed, dict) else None
    if not isinstance(state, dict):
        return None
    status = state.get("Status")
    running = state.get("Running")
    if not isinstance(status, str) or not isinstance(running, bool):
        return None
    return status, running


def _runtime_names(reply: bytes) -> list[str] | None:
    try:
        parsed = json.loads(reply)
    except ValueError:
        return None
    runtimes = parsed.get("Runtimes") if isinstance(parsed, dict) else None
    if not isinstance(runtimes, dict):
        return None
    return sorted(runtimes)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise PolicyViolation("Request is malformed.")
    return result


class _ProxyHandler(BaseHTTPRequestHandler):
    server: ProxyServer  # type: ignore[assignment]
    timeout = CLIENT_TIMEOUT_SECONDS

    def log_message(self, format: str, *args: Any) -> None:
        """Silence stdlib access logs; denials are logged with a safe reason instead."""

    def _handle(self) -> None:
        try:
            route = classify_request(self.command, self.path)
            body = self._read_body(route)
            self._check_ownership(route)
            if route.action == "attach":
                self._stream(route)
            elif route.action == "info":
                self._runtimes(route)
            else:
                self._forward(route, body)
        except PolicyViolation as violation:
            log.warning("sandbox_proxy_denied", reason=str(violation))
            self._reply(403, json.dumps({"message": str(violation)}).encode())

    do_GET = do_POST = do_DELETE = _handle

    def _deny(self) -> None:
        log.warning("sandbox_proxy_denied", reason="Docker call not allowed.")
        self._reply(403, b'{"message": "Docker call not allowed."}')

    do_HEAD = do_PUT = do_PATCH = do_OPTIONS = _deny

    def _read_body(self, route: Route) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            self._violation("Chunked requests are not allowed.")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._violation("Request is malformed.")
        limit = MAX_CREATE_BODY_BYTES if route.action == "create" else 0
        if not 0 <= length <= limit:
            self._violation("Request body is not allowed.")
        if route.action != "create":
            return b""
        try:
            parsed = json.loads(self.rfile.read(length), object_pairs_hook=_reject_duplicate_keys)
        except (ValueError, RecursionError):
            self._violation("Request is malformed.")
        validate_create(parsed, self.server.policy)
        # Forward what was validated, not the client's bytes, so parsers can't disagree.
        return json.dumps(parsed).encode()

    def _check_ownership(self, route: Route) -> None:
        if route.container_id is not None and route.container_id not in self.server.containers:
            self._violation("Container is not managed by the sandbox.")

    def _forward(self, route: Route, body: bytes) -> None:
        name: str | None = None
        if route.action == "create":
            for unresolved in self.server.containers.unresolved():
                self._cleanup_create(unresolved)
            name = f"attacksurf-{uuid4().hex}"
            if not self.server.containers.reserve(name):
                self._reply(429, b'{"message": "Too many sandboxes."}')
                return
            route = Route("create", None, f"{route.target}?name={name}")
        self._forward_reserved(route, body, name)

    def _cleanup_create(self, name: str) -> None:
        """Only proxy-generated names are eligible; unknown outcomes keep their slot.

        A 404 is not proof of absence: a timed-out create may still finish later.
        Retry cleanup on the next create; release only after confirmed deletion.
        """
        try:
            status, _ = _docker_call(
                self.server.docker_socket,
                "DELETE",
                f"/containers/{name}?force=1",
                timeout=DOCKER_TIMEOUT_SECONDS,
                body=b"",
            )
        except _DockerUnavailable:
            return
        if status == HTTPStatus.NO_CONTENT:
            self.server.containers.release(name)

    def _forward_reserved(self, route: Route, body: bytes, name: str | None) -> None:
        timeout = RUN_TIMEOUT_SECONDS if route.action == "wait" else DOCKER_TIMEOUT_SECONDS
        method = "DELETE" if route.action == "remove" else "POST"
        headers = {"Content-Type": "application/json"} if name else {}
        try:
            status, reply = _docker_call(
                self.server.docker_socket,
                method,
                route.target,
                timeout=timeout,
                body=body,
                headers=headers,
            )
        except _DockerUnavailable as error:
            if name:
                self._finish_create(name, uncertain=error.sent)
            self._reply(502, b'{"message": "Docker is unavailable."}')
            return
        valid = self._record(route, status, reply)
        if name:
            uncertain = not (
                (status == HTTPStatus.CREATED and valid)
                or HTTPStatus.BAD_REQUEST <= status < HTTPStatus.INTERNAL_SERVER_ERROR
            )
            self._finish_create(name, uncertain=uncertain)
        if not valid:
            self._reply(502, b'{"message": "Docker sent an invalid reply."}')
            return
        self._reply(status, reply)

    def _finish_create(self, name: str, *, uncertain: bool) -> None:
        if uncertain:
            self.server.containers.uncertain(name)
            self._cleanup_create(name)
        else:
            self.server.containers.release(name)

    def _record(self, route: Route, status: int, reply: bytes) -> bool:
        """Update ownership from Docker's answer; False when a create reply can't be trusted."""
        containers = self.server.containers
        if route.action == "create" and status == HTTPStatus.CREATED:
            container_id = _created_id(reply)
            if container_id is None:
                return False
            containers.add(container_id)
        elif (
            route.action == "start"
            and status in (HTTPStatus.NO_CONTENT, HTTPStatus.NOT_MODIFIED)
            and route.container_id
        ):
            containers.mark_started(route.container_id)
        elif (
            route.action == "wait"
            and route.target.endswith("?condition=removed")
            and status == HTTPStatus.OK
            and _wait_succeeded(reply)
            and route.container_id
        ) or (
            route.action == "remove"
            and (
                HTTPStatus.OK <= status < HTTPStatus.MULTIPLE_CHOICES
                or status == HTTPStatus.NOT_FOUND
            )
            and route.container_id
        ):
            containers.discard(route.container_id)
        return True

    def _runtimes(self, route: Route) -> None:
        """Answer with the registered runtime names only: the rest of Docker's info (host
        paths, labels, registry and swarm settings) stays behind the proxy (ADR 0023)."""
        names = self.server.runtimes.get(lambda: self._fetch_runtimes(route))
        if names is None:
            self._reply(502, b'{"message": "Docker runtimes are unavailable."}')
            return
        self._reply(200, json.dumps({"Runtimes": names}).encode())

    def _fetch_runtimes(self, route: Route) -> list[str] | None:
        """Ask the daemon; log why it failed (status only, never reply contents)."""
        try:
            status, reply = _docker_call(
                self.server.docker_socket,
                "GET",
                route.target,
                timeout=DOCKER_TIMEOUT_SECONDS,
                limit=MAX_DOCKER_INFO_BYTES,
            )
        except _DockerUnavailable:
            log.warning("sandbox_proxy_info_failed", reason="docker_unavailable")
            return None
        if status != HTTPStatus.OK:
            log.warning("sandbox_proxy_info_failed", reason="docker_status", status=status)
            return None
        names = _runtime_names(reply)
        if names is None:
            log.warning("sandbox_proxy_info_failed", reason="invalid_reply")
        return names

    def _stream(self, route: Route) -> None:
        """Relay the hijacked attach stream. One way only: nothing reaches the container."""
        request = (
            f"POST {route.target} HTTP/1.1\r\nHost: docker\r\n"
            "Connection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n"
        )
        started = False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as upstream:
                upstream.settimeout(RUN_TIMEOUT_SECONDS)
                upstream.connect(self.server.docker_socket)
                upstream.sendall(request.encode())
                while chunk := upstream.recv(64 * 1024):
                    started = True
                    self.wfile.write(chunk)
        except OSError:
            if not started:
                self._reply(502, b'{"message": "Docker is unavailable."}')

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    @staticmethod
    def _violation(message: str) -> NoReturn:
        raise PolicyViolation(message)
