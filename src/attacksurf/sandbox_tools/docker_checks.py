"""Pure-stdlib Dockerfile misconfiguration checks (#95).

Runs inside the sandbox image (`sandbox_tools/` must import only the standard library).
Never emits raw secret values from `ENV`/`ARG` instructions; only the instruction name and
variable name are reported.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MAX_IMAGE_CHARS = 160
MAX_URL_CHARS = 160
MAX_VAR_CHARS = 80
MAX_USER_CHARS = 80
MAX_EXPOSED_PORTS = 8
MAX_ENTRYPOINT_CMD_CHARS = 64
MAX_INVENTORY_PATH_CHARS = 512
_MIN_PAIR_TOKENS = 2
_MIN_FROM_ALIAS_TOKENS = 3
_MAX_PORT = 65535
_PORT_SPEC_RE = re.compile(r"^([1-9]\d{0,4})(?:/(tcp|udp))?$", re.IGNORECASE)

_ESCAPE_DIRECTIVE_RE = re.compile(r"^#\s*escape\s*=\s*([\\`])\s*$", re.IGNORECASE)
# Match <<-? outside quotes; optional quotes around the delimiter word are part of the operator.
_HEREDOC_RE = re.compile(
    r"<<-?(?:\"([A-Za-z_][A-Za-z0-9_]*)\"|'([A-Za-z_][A-Za-z0-9_]*)'|([A-Za-z_][A-Za-z0-9_]*))"
)
_HEREDOC_KEYWORDS = frozenset({"RUN", "COPY", "ADD"})
_ADD_OPTION_RE = re.compile(r"^--[A-Za-z][\w]*(?:=(?:\"[^\"]*\"|'[^']*'|\S+))?\s+")
_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_VAR_REF_ONLY_RE = re.compile(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$")
_REMOTE_URL_RE = re.compile(r"^(?:https?|ftp|git)://|^git@", re.IGNORECASE)

_SECRET_NAME_RE = re.compile(
    r"(?:^|_)(?:"
    r"PASS(?:WORD|WD|PHRASE)?"
    r"|SECRET(?:_KEY)?"
    r"|API_?KEY"
    r"|ACCESS_?KEY(?:_ID)?"
    r"|PRIVATE_?KEY"
    r"|(?:AUTH|ACCESS|REFRESH|API|GITHUB|GITLAB|NPM|SLACK|STRIPE|BEARER|SESSION|OAUTH)_TOKEN"
    r"|TOKEN"
    r"|CLIENT_SECRET"
    r"|CREDENTIAL(?:S)?"
    r"|SIGNING_KEY"
    r"|ENCRYPTION_KEY"
    r"|MASTER_KEY"
    r"|DB_PASS(?:WORD)?"
    r")(?:$|_)",
    re.IGNORECASE,
)
_SAFE_NAME_SUFFIX_RE = re.compile(
    r"(?:^|_)(?:"
    r"FILE|PATH|DIR|NAME|TTL|EXPIRY|EXPIRE|TIMEOUT|LENGTH|LEN|HEADER|TYPE|FORMAT"
    r"|PUBLIC_KEY|SHA256|SHA512|CHECKSUM|DIGEST|VERSION|ENABLED|DISABLED|COUNT|MAX|MIN|MODE|URL"
    r")$",
    re.IGNORECASE,
)
_PLACEHOLDER_VALUES = frozenset(
    {
        "",
        "none",
        "null",
        "nil",
        "true",
        "false",
        "changeme",
        "change-me",
        "change_me",
        "placeholder",
        "example",
        "dummy",
        "test",
        "xxx",
        "xxxx",
        "todo",
        "replace-me",
        "replace_me",
        "unset",
    }
)
_SECRET_VALUE_RE = re.compile(
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|(?:https?|postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@[^/\s]+",
    re.IGNORECASE,
)


@dataclass
class _Stage:
    from_line: int
    alias: str | None
    effective_user: str | None = None
    last_user_line: int | None = None


def is_dockerfile_path(rel_path: str) -> bool:
    """True when `rel_path` names a Dockerfile or Containerfile."""
    norm = rel_path.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1]
    lower = name.lower()
    if lower.endswith(".dockerignore"):
        return False
    if lower in {"dockerfile", "containerfile"}:
        return True
    if lower.startswith(("dockerfile.", "containerfile.")):
        return True
    return lower.endswith((".dockerfile", ".containerfile"))


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _heredoc_delimiters(args: str) -> list[str]:
    """Return Dockerfile heredoc delimiters that appear outside quoted shell strings.

    Quoted delimiter words (`<<'EOF'` / `<<"EOF"`) are still real heredocs. A `<<` sequence
    that sits inside a shell string (e.g. `echo "<<EOF"`) is not.
    """
    delimiters: list[str] = []
    i = 0
    length = len(args)
    while i < length:
        ch = args[i]
        if ch == "'":
            i += 1
            while i < length and args[i] != "'":
                i += 1
            i += 1 if i < length else 0
            continue
        if ch == '"':
            i += 1
            while i < length:
                if args[i] == "\\" and i + 1 < length:
                    i += 2
                    continue
                end = args[i] == '"'
                i += 1
                if end:
                    break
            continue
        match = _HEREDOC_RE.match(args, i)
        if match:
            delimiter = match.group(1) or match.group(2) or match.group(3)
            delimiters.append(delimiter)
            i = match.end()
            continue
        i += 1
    return delimiters


def _skip_heredoc_bodies(keyword: str, args: str, lines: list[str], pos: int) -> int:
    """Advance past heredoc bodies so their lines are never parsed as instructions.

    Heredoc content belongs to the enclosing `RUN`/`COPY`/`ADD` (Dockerfile reference), so a
    copied `USER nobody` line must not change the effective user of the stage. Quoted shell text
    such as `echo "<<EOF"` is not a heredoc operator and must not consume later instructions.
    """
    if keyword not in _HEREDOC_KEYWORDS:
        return pos
    for delimiter in _heredoc_delimiters(args):
        while pos < len(lines):
            line = lines[pos]
            pos += 1
            if line.strip() == delimiter:
                break
    return pos


def _parse_instructions(text: str) -> list[tuple[str, str, int]]:
    """Join Dockerfile continuations and return `(INSTRUCTION, args, start_line)` tuples."""
    lines = text.splitlines()
    escape = "\\"
    idx = 0
    # Parser directives must appear at the very top before any empty line or instruction.
    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped.startswith("#"):
            break
        esc_match = _ESCAPE_DIRECTIVE_RE.fullmatch(stripped)
        if esc_match:
            escape = esc_match.group(1)
        idx += 1

    instructions: list[tuple[str, str, int]] = []
    pos = 0
    total = len(lines)
    while pos < total:
        raw = lines[pos]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            pos += 1
            continue
        start_line = pos + 1
        parts: list[str] = []
        while pos < total:
            current = lines[pos]
            cur_stripped = current.strip()
            if parts and (not cur_stripped or cur_stripped.startswith("#")):
                # BuildKit ignores comment/blank lines inside a continued instruction.
                pos += 1
                continue
            rstripped = current.rstrip()
            if rstripped.endswith(escape):
                parts.append(rstripped[:-1])
                pos += 1
                continue
            parts.append(current)
            pos += 1
            break
        joined = " ".join(part.strip() for part in parts if part.strip()).strip()
        if not joined:
            continue
        split = joined.split(None, 1)
        keyword = split[0].upper()
        args = split[1].strip() if len(split) > 1 else ""
        instructions.append((keyword, args, start_line))
        pos = _skip_heredoc_bodies(keyword, args, lines, pos)
    return instructions


def _resolve_simple_args(value: str, args: dict[str, str]) -> str:
    def _sub(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        return args.get(name, match.group(0))

    return re.sub(r"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})", _sub, value)


def _strip_leading_flags(tokens: list[str]) -> list[str]:
    idx = 0
    while idx < len(tokens) and tokens[idx].startswith("--"):
        idx += 1
    return tokens[idx:]


def _tokenize(args: str) -> list[str]:
    try:
        return shlex.split(args, posix=True)
    except ValueError:
        return args.split()


def _strip_leading_add_options(args: str) -> str:
    """Remove leading ADD options so JSON-form args are recognized after `--chmod=…`."""
    trimmed = args.lstrip()
    while True:
        match = _ADD_OPTION_RE.match(trimmed)
        if match is None:
            return trimmed
        trimmed = trimmed[match.end() :]


def _add_has_checksum(args: str) -> bool:
    """True when ADD includes `--checksum=…` before its sources."""
    trimmed = args.lstrip()
    while True:
        match = _ADD_OPTION_RE.match(trimmed)
        if match is None:
            return False
        option = match.group(0).strip()
        if option == "--checksum" or option.startswith("--checksum="):
            return True
        trimmed = trimmed[match.end() :]


def _parse_add_sources(args: str) -> list[str]:
    trimmed = _strip_leading_add_options(args.strip())
    if trimmed.startswith("["):
        try:
            parsed = json.loads(trimmed)
        except ValueError:
            parsed = None
        if isinstance(parsed, list) and all(isinstance(item, str) for item in parsed):
            return parsed[:-1] if len(parsed) >= _MIN_PAIR_TOKENS else []
    tokens = _strip_leading_flags(_tokenize(trimmed))
    return tokens[:-1] if len(tokens) >= _MIN_PAIR_TOKENS else []


def _sanitize_remote_url(raw: str) -> str:
    if raw.lower().startswith("git@"):
        host_part = raw.split(":", 1)[0]
        return _truncate(host_part, MAX_URL_CHARS)
    try:
        parts = urlsplit(raw)
        host = parts.hostname or ""
        netloc = f"{host}:{parts.port}" if parts.port else host
        cleaned = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except ValueError:
        # An unparsable URL (e.g. an out-of-range port) can still carry `user:password@`
        # userinfo, so never fall back to the raw text.
        scheme = raw.split("://", 1)[0].strip().lower() if "://" in raw else ""
        cleaned = f"{scheme}://[redacted]" if scheme else "[redacted]"
    return _truncate(cleaned, MAX_URL_CHARS)


def _parse_env_or_arg(keyword: str, args: str) -> list[tuple[str, str]]:
    """Extract `(variable_name, literal_value)` pairs from an ENV or ARG instruction."""
    stripped = args.strip()
    if not stripped:
        return []
    tokens = _tokenize(stripped)
    if not tokens:
        return []
    if keyword == "ENV" and "=" not in tokens[0]:
        # Legacy two-part syntax: `ENV KEY value with spaces`
        split = stripped.split(None, 1)
        if len(split) < _MIN_PAIR_TOKENS:
            return []
        return [(split[0], _strip_outer_quotes(split[1].strip()))]
    pairs: list[tuple[str, str]] = []
    for token in tokens:
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        if key:
            pairs.append((key, _strip_outer_quotes(value)))
    return pairs


def _strip_outer_quotes(value: str) -> str:
    if len(value) >= _MIN_PAIR_TOKENS and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    if lowered.startswith(("your-", "your_", "<")) and (
        lowered.endswith(">") or lowered.startswith(("your-", "your_"))
    ):
        return True
    return bool(_VAR_REF_ONLY_RE.fullmatch(value.strip()))


def _is_secret_assignment(key: str, value: str) -> bool:
    stripped = value.strip()
    if not stripped or _is_placeholder(stripped):
        return False
    if _SECRET_VALUE_RE.search(stripped):
        return True
    if _SAFE_NAME_SUFFIX_RE.search(key):
        return False
    return bool(_SECRET_NAME_RE.search(key))


def _is_unpinned_or_latest_image(image: str) -> bool:
    ref = image.strip()
    if not ref or ref.lower() == "scratch":
        return False
    if _DIGEST_RE.search(ref):
        return False
    if _VAR_REF_ONLY_RE.fullmatch(ref):
        return False
    last_segment = ref.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.rsplit(":", 1)[1].strip().lower()
    return tag in {"", "latest"}


def _is_root_user(user_spec: str) -> bool:
    user_part = user_spec.strip().strip("'\"").split(":", 1)[0].strip().lower()
    return user_part in {"", "root", "0"}


def _check_secret_instruction(
    keyword: str,
    args: str,
    line: int,
    rel_path: str,
    *,
    global_args: dict[str, str],
    before_first_from: bool,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for key, val in _parse_env_or_arg(keyword, args):
        if keyword == "ARG" and before_first_from:
            global_args[key] = val
        if _is_secret_assignment(key, val):
            var = _truncate(key, MAX_VAR_CHARS)
            findings.append(
                {
                    "rule": "code.docker.secret_in_env",
                    "family": "docker",
                    "path": rel_path,
                    "line": line,
                    "detail": f"{keyword} sets a hardcoded secret for {var}.",
                    "meta": {"instruction": keyword, "variable": var},
                }
            )
    return findings


def _handle_from_instruction(
    args: str,
    line: int,
    rel_path: str,
    *,
    global_args: dict[str, str],
    stages: list[_Stage],
    stages_by_alias: dict[str, _Stage],
) -> list[dict[str, Any]]:
    tokens = _strip_leading_flags(_tokenize(args))
    if not tokens:
        return []
    raw_image = tokens[0]
    alias = (
        tokens[2].lower()
        if len(tokens) >= _MIN_FROM_ALIAS_TOKENS and tokens[1].upper() == "AS"
        else None
    )
    findings: list[dict[str, Any]] = []
    parent_stage = stages_by_alias.get(raw_image.lower())
    if parent_stage is not None:
        stage = _Stage(
            from_line=line,
            alias=alias,
            effective_user=parent_stage.effective_user,
            last_user_line=parent_stage.last_user_line,
        )
    else:
        stage = _Stage(from_line=line, alias=alias)
        resolved_image = _resolve_simple_args(raw_image, global_args)
        if _is_unpinned_or_latest_image(resolved_image):
            shown_image = _truncate(resolved_image, MAX_IMAGE_CHARS)
            findings.append(
                {
                    "rule": "code.docker.latest_tag",
                    "family": "docker",
                    "path": rel_path,
                    "line": line,
                    "detail": f"Base image {shown_image!r} uses :latest or an unpinned tag.",
                    "meta": {"instruction": "FROM", "image": shown_image},
                }
            )
    stages.append(stage)
    if alias:
        stages_by_alias[alias] = stage
    return findings


def _check_add_instruction(args: str, line: int, rel_path: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if _add_has_checksum(args):
        # Docker verifies remote ADD sources when `--checksum=` is present.
        return findings
    for src in _parse_add_sources(args):
        if _REMOTE_URL_RE.match(src.strip()):
            safe_url = _sanitize_remote_url(src.strip())
            findings.append(
                {
                    "rule": "code.docker.add_remote_url",
                    "family": "docker",
                    "path": rel_path,
                    "line": line,
                    "detail": f"ADD fetches remote URL {safe_url!r} without checksum.",
                    "meta": {"instruction": "ADD", "url": safe_url},
                }
            )
    return findings


def _check_final_stage_user(final: _Stage, rel_path: str) -> dict[str, Any] | None:
    if final.effective_user is None:
        return {
            "rule": "code.docker.root_user",
            "family": "docker",
            "path": rel_path,
            "line": final.from_line,
            "detail": "Final Dockerfile stage omits a non-root USER instruction.",
            "meta": {"instruction": "USER", "user": "root"},
        }
    if _is_root_user(final.effective_user):
        shown_user = _truncate(final.effective_user, MAX_USER_CHARS)
        return {
            "rule": "code.docker.root_user",
            "family": "docker",
            "path": rel_path,
            "line": final.last_user_line or final.from_line,
            "detail": f"Final Dockerfile stage sets USER to root ({shown_user!r}).",
            "meta": {"instruction": "USER", "user": shown_user},
        }
    return None


def scan_dockerfile(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Analyze one Dockerfile and return normalized config finding dicts."""
    instructions = _parse_instructions(text)
    if not instructions:
        return []

    findings: list[dict[str, Any]] = []
    global_args: dict[str, str] = {}
    stage_vars: dict[str, str] = {}
    stages: list[_Stage] = []
    stages_by_alias: dict[str, _Stage] = {}

    for keyword, args, line in instructions:
        if keyword in {"ARG", "ENV"}:
            findings.extend(
                _check_secret_instruction(
                    keyword,
                    args,
                    line,
                    rel_path,
                    global_args=global_args,
                    before_first_from=not stages,
                )
            )
            stage_vars.update(dict(_parse_env_or_arg(keyword, args)))
        elif keyword == "FROM":
            stage_vars = {}
            findings.extend(
                _handle_from_instruction(
                    args,
                    line,
                    rel_path,
                    global_args=global_args,
                    stages=stages,
                    stages_by_alias=stages_by_alias,
                )
            )
        elif keyword == "USER" and stages and args.strip():
            # Resolve statically known ARG/ENV values so `USER ${UID}` with `ARG UID=0`
            # is still recognized as root.
            stages[-1].effective_user = _resolve_simple_args(
                args.strip(), {**global_args, **stage_vars}
            )
            stages[-1].last_user_line = line
        elif keyword == "ADD":
            findings.extend(_check_add_instruction(args, line, rel_path))

    if stages:
        user_finding = _check_final_stage_user(stages[-1], rel_path)
        if user_finding is not None:
            findings.append(user_finding)

    return findings


def _parse_expose_ports(args: str, vars_map: dict[str, str]) -> list[str]:
    resolved = _resolve_simple_args(args, vars_map)
    ports: list[str] = []
    for raw_token in _tokenize(resolved):
        token = _strip_outer_quotes(raw_token.strip())
        match = _PORT_SPEC_RE.fullmatch(token)
        if not match:
            continue
        port_num = int(match.group(1))
        if port_num > _MAX_PORT:
            continue
        proto = match.group(2)
        normalized = f"{port_num}/{proto.lower()}" if proto else str(port_num)
        if normalized not in ports:
            ports.append(normalized)
    return ports


def _extract_command_executable(args: str) -> str | None:
    stripped = args.strip()
    if not stripped:
        return None
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
        if isinstance(parsed, list) and parsed and isinstance(parsed[0], str):
            token = parsed[0].strip()
            return _truncate(token, MAX_ENTRYPOINT_CMD_CHARS) if token else None
    for token in _tokenize(stripped):
        clean = token.strip()
        if not clean:
            continue
        # Skip leading shell env assignments (`KEY=VAL cmd`) so values are never emitted.
        if "=" in clean and not clean.startswith(("/", ".")):
            continue
        return _truncate(clean, MAX_ENTRYPOINT_CMD_CHARS)
    return None


def _append_expose_ports(target: list[str], args: str, vars_map: dict[str, str]) -> None:
    for port in _parse_expose_ports(args, vars_map):
        if port not in target and len(target) < MAX_EXPOSED_PORTS:
            target.append(port)


@dataclass
class _StageInventory:
    exposed_ports: list[str]
    entrypoint_cmd: str | None = None
    default_cmd: str | None = None


def _start_stage_inventory(
    args: str, stages_by_alias: dict[str, _StageInventory]
) -> _StageInventory:
    tokens = _strip_leading_flags(_tokenize(args))
    if not tokens:
        return _StageInventory(exposed_ports=[])
    raw_image = tokens[0].lower()
    alias = (
        tokens[2].lower()
        if len(tokens) >= _MIN_FROM_ALIAS_TOKENS and tokens[1].upper() == "AS"
        else None
    )
    parent = stages_by_alias.get(raw_image)
    if parent is not None:
        stage = _StageInventory(
            exposed_ports=list(parent.exposed_ports),
            entrypoint_cmd=parent.entrypoint_cmd,
            default_cmd=parent.default_cmd,
        )
    else:
        stage = _StageInventory(exposed_ports=[])
    if alias:
        stages_by_alias[alias] = stage
    return stage


def extract_dockerfile_inventory(rel_path: str, text: str) -> dict[str, Any] | None:
    """Extract bounded final-stage `EXPOSE` ports and `ENTRYPOINT`/`CMD` executable only."""
    instructions = _parse_instructions(text)
    if not instructions:
        return None

    global_args: dict[str, str] = {}
    stage_vars: dict[str, str] = {}
    stages_by_alias: dict[str, _StageInventory] = {}
    current: _StageInventory | None = None

    for keyword, args, _ in instructions:
        if keyword in {"ARG", "ENV"}:
            target = global_args if (current is None and keyword == "ARG") else stage_vars
            target.update(_parse_env_or_arg(keyword, args))
        elif keyword == "FROM":
            stage_vars = {}
            current = _start_stage_inventory(args, stages_by_alias)
        elif current is not None and keyword == "EXPOSE":
            _append_expose_ports(current.exposed_ports, args, {**global_args, **stage_vars})
        elif current is not None and keyword == "ENTRYPOINT":
            current.entrypoint_cmd = _extract_command_executable(args)
            current.default_cmd = None
        elif current is not None and keyword == "CMD":
            current.default_cmd = _extract_command_executable(args)

    if current is None:
        return None
    command = current.entrypoint_cmd or current.default_cmd
    if not current.exposed_ports and command is None:
        return None
    result: dict[str, Any] = {
        "path": _truncate(rel_path, MAX_INVENTORY_PATH_CHARS),
        "exposed_ports": current.exposed_ports,
    }
    if command is not None:
        result["command"] = command
    return result
