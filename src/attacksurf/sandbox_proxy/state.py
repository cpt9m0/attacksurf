"""Durable container tracking state for `sandbox-proxy` restarts (#213)."""

import json
import math
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import structlog

STATE_VERSION = 1
_BOUNDS_LEN = 2
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
PROXY_NAME_RE = re.compile(r"^attacksurf-[0-9a-f]{32}$")

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class ProxyStateSnapshot:
    """Validated snapshot of proxy-created container IDs, pending names, and strays."""

    containers: dict[str, tuple[float, float]] = field(default_factory=dict)
    pending: dict[str, float] = field(default_factory=dict)
    strays: frozenset[str] = field(default_factory=frozenset)


def is_valid_ref(ref: object) -> bool:
    return isinstance(ref, str) and (
        CONTAINER_ID_RE.fullmatch(ref) is not None or PROXY_NAME_RE.fullmatch(ref) is not None
    )


def _finite_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    num = float(value)
    return num if math.isfinite(num) else None


def _parse_containers(raw: object) -> dict[str, tuple[float, float]]:
    if not isinstance(raw, dict):
        return {}
    result: dict[str, tuple[float, float]] = {}
    for cid, bounds in raw.items():
        if not isinstance(cid, str) or CONTAINER_ID_RE.fullmatch(cid) is None:
            continue
        if not isinstance(bounds, (list, tuple)) or len(bounds) != _BOUNDS_LEN:
            continue
        created_at = _finite_number(bounds[0])
        deadline = _finite_number(bounds[1])
        if created_at is not None and deadline is not None:
            result[cid] = (created_at, deadline)
    return result


def _parse_pending(raw: object) -> dict[str, float]:
    if not isinstance(raw, dict):
        return {}
    result: dict[str, float] = {}
    for name, deadline in raw.items():
        if not isinstance(name, str) or PROXY_NAME_RE.fullmatch(name) is None:
            continue
        ts = _finite_number(deadline)
        if ts is not None:
            result[name] = ts
    return result


def _parse_strays(raw: object) -> frozenset[str]:
    if not isinstance(raw, list):
        return frozenset()
    return frozenset(item for item in raw if isinstance(item, str) and is_valid_ref(item))


def load_state(path: Path) -> ProxyStateSnapshot:
    """Load persisted proxy tracking state, filtering to strict sandbox IDs and names."""
    if path.parent.is_symlink() or path.is_symlink():
        log.warning("sandbox_proxy_state_unsafe", reason="symlink")
        return ProxyStateSnapshot()
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ProxyStateSnapshot()
    except (OSError, UnicodeDecodeError) as exc:
        log.warning("sandbox_proxy_state_load_failed", error=type(exc).__name__)
        return ProxyStateSnapshot()

    try:
        parsed: Any = json.loads(raw_text)
    except ValueError:
        log.warning("sandbox_proxy_state_load_failed", error="invalid_json")
        return ProxyStateSnapshot()

    if not isinstance(parsed, dict) or parsed.get("version") != STATE_VERSION:
        log.warning("sandbox_proxy_state_load_failed", error="invalid_schema")
        return ProxyStateSnapshot()

    return ProxyStateSnapshot(
        containers=_parse_containers(parsed.get("containers")),
        pending=_parse_pending(parsed.get("pending")),
        strays=_parse_strays(parsed.get("strays")),
    )


def save_state(path: Path, snapshot: ProxyStateSnapshot) -> None:
    """Atomically write `snapshot` to `path` with mode `0600` (best-effort on `OSError`)."""
    if path.parent.is_symlink() or path.is_symlink():
        log.warning("sandbox_proxy_state_unsafe", reason="symlink")
        return
    payload = {
        "version": STATE_VERSION,
        "containers": {cid: [c, d] for cid, (c, d) in sorted(snapshot.containers.items())},
        "pending": dict(sorted(snapshot.pending.items())),
        "strays": sorted(snapshot.strays),
    }
    encoded = json.dumps(payload, separators=(",", ":")) + "\n"
    tmp_path: Path | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".state.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    except OSError as exc:
        log.warning("sandbox_proxy_state_save_failed", error=type(exc).__name__)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
