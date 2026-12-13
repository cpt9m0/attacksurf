"""Pure-stdlib GitHub Actions workflow misconfiguration checks (#95).

Runs inside the sandbox image (`sandbox_tools/` must import only the standard library).
Implements a minimal, line-tracking YAML subset parser covering the constructs used by
GitHub Actions workflows so findings carry accurate 1-based line numbers without third-party
dependencies.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

MAX_EXPRESSION_CHARS = 120
MAX_ACTION_CHARS = 160
MAX_REF_CHARS = 160
MAX_NAME_CHARS = 80
MAX_DEPLOY_ACTIONS_PER_JOB = 8
MAX_ENV_NAME_CHARS = 64
MAX_DEPLOY_ACTION_CHARS = 100
MAX_INVENTORY_PATH_CHARS = 512

_DEPLOY_ACTIONS = frozenset(
    {
        "actions/deploy-pages",
        "amondnet/vercel-action",
        "aws-actions/amazon-ecr-login",
        "aws-actions/amazon-ecs-deploy-task-definition",
        "aws-actions/configure-aws-credentials",
        "azure/k8s-deploy",
        "azure/login",
        "azure/webapps-deploy",
        "cloudflare/wrangler-action",
        "docker/build-push-action",
        "docker/login-action",
        "fly-apps/setup-flyctl",
        "google-github-actions/auth",
        "google-github-actions/deploy-appengine",
        "google-github-actions/deploy-cloud-functions",
        "google-github-actions/deploy-cloudrun",
        "hashicorp/setup-terraform",
        "heroku/deploy-action",
        "render-oss/render-deploy-action",
    }
)

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_UNTRUSTED_EVENT_RE = re.compile(r"\bgithub\.(?:event\.[A-Za-z0-9_.\[\]*-]+|head_ref)\b")
_PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\b"
    r"|github\.head_ref\b"
    r"|refs/pull/\$\{\{[^}]*github\.event\.(?:pull_request\.number|number|issue\.number)[^}]*\}\}/(?:head|merge)\b",
    re.IGNORECASE,
)
_BLOCK_SCALAR_RE = re.compile(r"^([|>])([+-]?[1-9]?|[1-9]?[+-]?)\s*(?:#.*)?$")
_FIRST_PARTY_ACTION_ORGS = frozenset({"actions", "github"})
_WORKFLOW_PATH_PARTS = 3
_MIN_QUOTED_LEN = 2
_MIN_ACTION_SEGMENTS = 2


@dataclass(frozen=True)
class _Node:
    value: Any
    line: int


def repository_wrapper_prefix(paths: Iterable[str]) -> str:
    """Return the single enclosing directory of an extracted archive, if it has one.

    GitHub's archive downloads wrap every file in `<repo>-<ref>/`; repository-root files are
    then one level deeper than the layout `is_workflow_path` expects. Only a wrapper that
    contains every extracted file is stripped, so a repository with genuine top-level files or
    several top-level directories keeps its paths unchanged.
    """
    prefix = ""
    for path in paths:
        norm = path.replace("\\", "/")
        if "/" not in norm:
            return ""
        first = norm.split("/", 1)[0]
        # `.github/` and other dot-directories are repository-root content, never an archive
        # wrapper; stripping them would hide the very workflows this classification looks for.
        if first.startswith("."):
            return ""
        if prefix and first != prefix:
            return ""
        prefix = first
    return f"{prefix}/" if prefix else ""


def is_workflow_path(rel_path: str) -> bool:
    """True when `rel_path` is a GitHub Actions workflow YAML file."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    parts = norm.split("/")
    if len(parts) != _WORKFLOW_PATH_PARTS or parts[0] != ".github" or parts[1] != "workflows":
        return False
    lower = parts[2].lower()
    return lower.endswith((".yml", ".yaml")) and not lower.startswith(".")


def _consume_quoted(text: str, start: int) -> int:
    """Return index immediately after the quoted scalar at `start`, or -1 if unclosed."""
    quote = text[start]
    i = start + 1
    length = len(text)
    while i < length:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                if i + 1 < length and text[i + 1] == "'":
                    i += 2
                    continue
                return i + 1
            i += 1
            continue
        if ch == "\\" and i + 1 < length:
            i += 2
            continue
        if ch == '"':
            return i + 1
        i += 1
    return -1


def _strip_inline_comment(text: str) -> str:
    """Remove unquoted `# ...` comments (up to newline) from a YAML value fragment."""
    out: list[str] = []
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if ch in {"'", '"'}:
            end = _consume_quoted(text, i)
            if end < 0:
                out.append(text[i:])
                break
            out.append(text[i:end])
            i = end
            continue
        if ch == "#" and (i == 0 or text[i - 1].isspace()):
            while out and out[-1] in " \t":
                out.pop()
            nl = text.find("\n", i)
            if nl < 0:
                break
            i = nl
            continue
        out.append(ch)
        i += 1
    return "".join(out).rstrip()


def _unquote(raw: str) -> str:
    text = raw.strip()
    if len(text) >= _MIN_QUOTED_LEN and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= _MIN_QUOTED_LEN and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        return (
            inner.replace('\\"', '"')
            .replace("\\\\", "\\")
            .replace("\\n", "\n")
            .replace("\\t", "\t")
        )
    return text


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    length = len(inner)
    while i < length:
        ch = inner[i]
        if ch in {"'", '"'}:
            end = _consume_quoted(inner, i)
            if end < 0:
                buf.append(inner[i:])
                break
            buf.append(inner[i:end])
            i = end
            continue
        if ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            piece = "".join(buf).strip()
            if piece:
                items.append(piece)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _quoted_prefix_end(text: str) -> int:
    """Return index immediately after a leading quoted scalar in `text`, or -1."""
    start = len(text) - len(text.lstrip(" \t\r\n"))
    if start >= len(text) or text[start] not in {"'", '"'}:
        return -1
    return _consume_quoted(text, start)


def _find_mapping_colon(text: str, *, flow: bool = False) -> int:
    """Return the index of the key/value `:` separator outside quotes/brackets, or -1.

    YAML 1.2 permits JSON-style adjacent colons after quoted keys inside flow mappings
    (e.g. `{"uses":"someone/action@v1"}`) without requiring whitespace after `:`.
    """
    if flow:
        quoted_end = _quoted_prefix_end(text)
        if quoted_end >= 0:
            j = quoted_end
            while j < len(text) and text[j].isspace():
                j += 1
            return j if j < len(text) and text[j] == ":" else -1

    depth = 0
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if ch in {"'", '"'}:
            end = _consume_quoted(text, i)
            if end < 0:
                return -1
            i = end
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0 and (i + 1 == length or text[i + 1].isspace()):
            return i
        i += 1
    return -1


def _quoted_scalar_is_closed(text: str) -> bool:
    """True when `text` starts with a quote and that opening quote is closed."""
    if not text or text[0] not in {"'", '"'}:
        return False
    return _consume_quoted(text, 0) >= 0


def _flow_collection_is_closed(text: str) -> bool:
    """True when `text` is a balanced YAML flow sequence/mapping (quotes aware)."""
    cleaned = _strip_inline_comment(text).strip()
    if not cleaned or cleaned[0] not in {"[", "{"}:
        return False
    close_ch = "]" if cleaned[0] == "[" else "}"
    depth = 0
    i = 0
    length = len(cleaned)
    while i < length:
        ch = cleaned[i]
        if ch in {"'", '"'}:
            end = _consume_quoted(cleaned, i)
            if end < 0:
                return False
            i = end
            continue
        if ch in {"[", "{"}:
            depth += 1
        elif ch in {"]", "}"}:
            depth = max(0, depth - 1)
            if depth == 0:
                return ch == close_ch and i == length - 1
        i += 1
    return False


def _parse_flow_or_scalar(raw: str, line: int) -> _Node:
    cleaned = _strip_inline_comment(raw).strip()
    if not cleaned:
        return _Node(None, line)
    if cleaned.startswith("[") and cleaned.endswith("]"):
        items = [_parse_flow_or_scalar(item, line) for item in _split_flow_items(cleaned[1:-1])]
        return _Node(items, line)
    if cleaned.startswith("{") and cleaned.endswith("}"):
        mapping: dict[str, _Node] = {}
        for item in _split_flow_items(cleaned[1:-1]):
            colon = _find_mapping_colon(item, flow=True)
            if colon < 0:
                continue
            key = _unquote(item[:colon]).strip()
            val = _parse_flow_or_scalar(item[colon + 1 :], line)
            mapping[key] = val
        return _Node(mapping, line)
    return _Node(_unquote(cleaned), line)


class _YamlParser:
    """Line-tracking parser for the GitHub Actions YAML subset."""

    def __init__(self, text: str) -> None:
        self._lines = text.splitlines()
        self._pos = 0

    def parse(self) -> _Node | None:
        self._skip_ignorable()
        if self._pos >= len(self._lines):
            return None
        indent = self._indent(self._lines[self._pos])
        return self._parse_block(indent)

    def _indent(self, raw: str) -> int:
        expanded = raw.replace("\t", "  ")
        return len(expanded) - len(expanded.lstrip(" "))

    def _skip_ignorable(self) -> None:
        while self._pos < len(self._lines):
            stripped = self._lines[self._pos].strip()
            if not stripped or stripped.startswith("#") or stripped in {"---", "..."}:
                self._pos += 1
                continue
            break

    def _parse_block(self, min_indent: int) -> _Node:
        self._skip_ignorable()
        if self._pos >= len(self._lines):
            return _Node(None, max(1, len(self._lines)))
        line_text = self._lines[self._pos]
        indent = self._indent(line_text)
        stripped = line_text.lstrip(" \t")
        if stripped == "-" or stripped.startswith("- "):
            return self._parse_sequence(indent)
        if stripped.startswith(("{", "[")):
            start_line = self._pos + 1
            self._pos += 1
            return self._parse_flow_collection(stripped, start_line, indent, allow_same_indent=True)
        return self._parse_mapping(indent)

    def _parse_block_scalar(self, header_line: int, parent_indent: int, style: str) -> _Node:
        content_lines: list[tuple[int, str]] = []
        block_indent: int | None = None
        while self._pos < len(self._lines):
            raw = self._lines[self._pos]
            if not raw.strip():
                content_lines.append((self._pos + 1, ""))
                self._pos += 1
                continue
            ind = self._indent(raw)
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            stripped_prefix = raw[min(len(raw), block_indent) :]
            content_lines.append((self._pos + 1, stripped_prefix))
            self._pos += 1
        while content_lines and content_lines[-1][1] == "":
            content_lines.pop()
        if not content_lines:
            return _Node("", header_line)
        first_line = content_lines[0][0]
        joined = "\n".join(text for _, text in content_lines)
        if style == ">":
            joined = "\n".join(text for _, text in content_lines)
        return _Node(joined, first_line)

    def _parse_sequence_mapping_item(
        self, after_dash: str, colon: int, item_line: int, seq_indent: int
    ) -> _Node:
        key = _unquote(after_dash[:colon]).strip()
        rest = after_dash[colon + 1 :].strip()
        item_indent = seq_indent + 2
        # A block scalar's body is indented past the mapping key, not past the `-`; using
        # `seq_indent` here swallows sibling step properties (e.g. a trailing `env:`).
        entry_map: dict[str, _Node] = {key: self._parse_mapping_value(rest, item_line, item_indent)}
        while self._pos < len(self._lines):
            self._skip_ignorable()
            if self._pos >= len(self._lines):
                break
            next_raw = self._lines[self._pos]
            next_ind = self._indent(next_raw)
            if next_ind < item_indent or (
                next_ind == seq_indent and next_raw.lstrip(" \t").startswith("-")
            ):
                break
            if next_ind > item_indent:
                self._pos += 1
                continue
            next_stripped = next_raw.lstrip(" \t")
            next_colon = _find_mapping_colon(next_stripped)
            if next_colon < 0:
                break
            next_line = self._pos + 1
            next_key = _unquote(next_stripped[:next_colon]).strip()
            next_rest = next_stripped[next_colon + 1 :].strip()
            self._pos += 1
            entry_map[next_key] = self._parse_mapping_value(next_rest, next_line, next_ind)
        return _Node(entry_map, item_line)

    def _parse_sequence(self, seq_indent: int) -> _Node:
        start_line = self._pos + 1
        items: list[_Node] = []
        while self._pos < len(self._lines):
            self._skip_ignorable()
            if self._pos >= len(self._lines):
                break
            raw = self._lines[self._pos]
            ind = self._indent(raw)
            stripped = raw.lstrip(" \t")
            if ind != seq_indent or (stripped != "-" and not stripped.startswith("- ")):
                break
            item_line = self._pos + 1
            after_dash = stripped[1:].lstrip(" \t") if len(stripped) > 1 else ""
            self._pos += 1

            if not after_dash or after_dash.startswith("#"):
                self._skip_ignorable()
                if self._pos < len(self._lines) and self._indent(self._lines[self._pos]) > ind:
                    items.append(self._parse_block(self._indent(self._lines[self._pos])))
                else:
                    items.append(_Node(None, item_line))
                continue

            colon = _find_mapping_colon(after_dash)
            if colon >= 0:
                items.append(
                    self._parse_sequence_mapping_item(after_dash, colon, item_line, seq_indent)
                )
            elif after_dash.startswith(("[", "{")):
                items.append(self._parse_flow_collection(after_dash, item_line, seq_indent))
            else:
                items.append(_parse_flow_or_scalar(after_dash, item_line))
        return _Node(items, start_line)

    def _parse_plain_scalar(self, rest: str, key_line: int, key_indent: int) -> _Node:
        """Consume a plain scalar's more-indented continuation lines into one value.

        YAML lets a plain scalar continue over more-indented lines, and workflows use this
        to split a `run` script without a block indicator. Leaving the continuation lines
        unconsumed makes the rest of the script invisible to the step checks, so the same
        unsafe script could evade detection depending on how it is formatted. Newlines are
        kept instead of folded to spaces so a finding's line still maps to the source line.
        """
        parts = [_strip_inline_comment(rest).strip()]
        pending: list[str] = []
        pos = self._pos
        while pos < len(self._lines):
            raw = self._lines[pos]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                # Blank lines and comments between the parts keep the line numbering honest.
                pending.append("")
                pos += 1
                continue
            if self._indent(raw) <= key_indent:
                break
            parts.extend(pending)
            pending.clear()
            parts.append(_strip_inline_comment(stripped).strip())
            pos += 1
        self._pos = pos
        while parts and parts[-1] == "":
            parts.pop()
        return _Node("\n".join(parts), key_line)

    def _parse_quoted_scalar(self, rest: str, key_line: int, key_indent: int) -> _Node:
        """Consume a single-/double-quoted scalar through its closing quote.

        Workflows sometimes split a quoted `run` script across more-indented lines. Parsing
        only the opening line leaves the continuation unconsumed (and invisible to step
        checks), so the same unsafe expression could evade detection based on YAML quoting.
        """
        parts = [rest]
        while not _quoted_scalar_is_closed("\n".join(parts)):
            if self._pos >= len(self._lines):
                break
            raw = self._lines[self._pos]
            stripped = raw.strip()
            if stripped and self._indent(raw) <= key_indent:
                break
            parts.append(stripped)
            self._pos += 1
        joined = "\n".join(parts)
        return _Node(_unquote(_strip_inline_comment(joined).strip()), key_line)

    def _parse_flow_collection(
        self, rest: str, key_line: int, key_indent: int, *, allow_same_indent: bool = False
    ) -> _Node:
        """Consume a flow sequence/mapping through its closing bracket across lines.

        A value written as `steps: [` on one line with items on the following lines is still
        valid YAML. Parsing only the opening `[` as a scalar leaves later step bodies
        unconsumed, so unsafe `run`/`uses` entries can hide behind flow formatting.
        """
        parts = [rest]
        while not _flow_collection_is_closed("\n".join(parts)):
            if self._pos >= len(self._lines):
                break
            raw = self._lines[self._pos]
            ind = self._indent(raw)
            stripped = raw.strip()
            if ind < key_indent:
                break
            # YAML often closes `steps: [` with `]` at the same indent as the key. Accept a
            # closing bracket there, but stop before a sibling mapping key unless this flow
            # collection itself started a standalone block (e.g. a JSON-style workflow).
            if (
                not allow_same_indent
                and ind == key_indent
                and stripped
                and not stripped.startswith(("]", "}"))
            ):
                break
            parts.append(stripped)
            self._pos += 1
        return _parse_flow_or_scalar("\n".join(parts), key_line)

    def _parse_inline_value(self, rest: str, key_line: int, key_indent: int) -> _Node | None:
        block_match = _BLOCK_SCALAR_RE.fullmatch(rest)
        if block_match:
            return self._parse_block_scalar(key_line, key_indent, block_match.group(1))
        if rest.startswith("#"):
            return None
        if rest.startswith(("'", '"')):
            return self._parse_quoted_scalar(rest, key_line, key_indent)
        if rest.startswith(("[", "{")):
            return self._parse_flow_collection(rest, key_line, key_indent)
        return self._parse_plain_scalar(rest, key_line, key_indent)

    def _parse_mapping_value(self, rest: str, key_line: int, key_indent: int) -> _Node:
        if rest:
            inline = self._parse_inline_value(rest, key_line, key_indent)
            if inline is not None:
                return inline

        self._skip_ignorable()
        if self._pos >= len(self._lines):
            return _Node(None, key_line)
        next_raw = self._lines[self._pos]
        next_ind = self._indent(next_raw)
        next_stripped = next_raw.lstrip(" \t")
        if next_ind > key_indent:
            return self._parse_block(next_ind)
        if next_ind == key_indent and (next_stripped == "-" or next_stripped.startswith("- ")):
            return self._parse_sequence(next_ind)
        return _Node(None, key_line)

    def _parse_mapping(self, map_indent: int) -> _Node:
        start_line = self._pos + 1
        mapping: dict[str, _Node] = {}
        while self._pos < len(self._lines):
            self._skip_ignorable()
            if self._pos >= len(self._lines):
                break
            raw = self._lines[self._pos]
            ind = self._indent(raw)
            if ind < map_indent:
                break
            if ind > map_indent:
                # Skip unexpected over-indented continuation lines cleanly.
                self._pos += 1
                continue
            stripped = raw.lstrip(" \t")
            if stripped == "-" or stripped.startswith("- "):
                break
            colon = _find_mapping_colon(stripped)
            if colon < 0:
                self._pos += 1
                continue
            key_line = self._pos + 1
            key = _unquote(stripped[:colon]).strip()
            rest = stripped[colon + 1 :].strip()
            self._pos += 1
            mapping[key] = self._parse_mapping_value(rest, key_line, ind)
        return _Node(mapping, start_line)


def _has_pull_request_target(on_node: _Node | None) -> bool:
    if on_node is None:
        return False
    val = on_node.value
    if isinstance(val, str):
        return val.strip().lower() == "pull_request_target"
    if isinstance(val, list):
        return any(
            isinstance(item, _Node)
            and isinstance(item.value, str)
            and item.value.strip().lower() == "pull_request_target"
            for item in val
        )
    if isinstance(val, dict):
        return any(str(k).strip().lower() == "pull_request_target" for k in val)
    return False


def _is_checkout_action(uses_value: str) -> bool:
    target = uses_value.split("@", 1)[0].strip().lower()
    return target == "actions/checkout" or target.startswith("actions/checkout/")


def _is_unpinned_third_party_action(uses_value: str) -> bool:
    ref = uses_value.strip()
    if not ref or ref.startswith("./"):
        return False
    if ref.lower().startswith("docker://"):
        return _DOCKER_DIGEST_RE.search(ref) is None
    if "@" not in ref:
        path_part = ref
        version_part = ""
    else:
        path_part, version_part = ref.rsplit("@", 1)
    segments = [seg for seg in path_part.split("/") if seg]
    if len(segments) < _MIN_ACTION_SEGMENTS:
        return False
    owner = segments[0].lower()
    if owner in _FIRST_PARTY_ACTION_ORGS:
        return False
    return _SHA40_RE.fullmatch(version_part.strip()) is None


def _is_write_all(perm_node: _Node | None) -> bool:
    return (
        perm_node is not None
        and isinstance(perm_node.value, str)
        and perm_node.value.strip().lower() == "write-all"
    )


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _check_permissions(
    root: dict[str, _Node], jobs: dict[str, _Node], rel_path: str
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    top_perm = root.get("permissions")
    if top_perm is not None and _is_write_all(top_perm):
        findings.append(
            {
                "rule": "code.ci.excessive_permissions",
                "family": "ci",
                "path": rel_path,
                "line": top_perm.line,
                "detail": "Workflow grants top-level permissions: write-all.",
                "meta": {"reason": "write_all"},
            }
        )
    elif top_perm is None:
        jobs_missing_perms = not jobs or any(
            not isinstance(job_node.value, dict) or "permissions" not in job_node.value
            for job_node in jobs.values()
        )
        if jobs_missing_perms:
            findings.append(
                {
                    "rule": "code.ci.excessive_permissions",
                    "family": "ci",
                    "path": rel_path,
                    "line": 1,
                    "detail": "Workflow omits explicit top-level permissions.",
                    "meta": {"reason": "missing_permissions"},
                }
            )

    for job_name, job_node in jobs.items():
        if not isinstance(job_node.value, dict):
            continue
        job_perm = job_node.value.get("permissions")
        if job_perm is not None and _is_write_all(job_perm):
            short_job = _truncate(job_name, MAX_NAME_CHARS)
            findings.append(
                {
                    "rule": "code.ci.excessive_permissions",
                    "family": "ci",
                    "path": rel_path,
                    "line": job_perm.line,
                    "detail": f"Job {short_job!r} grants permissions: write-all.",
                    "meta": {"reason": "write_all", "job": short_job},
                }
            )
    return findings


def _check_step_run(
    run_node: _Node, rel_path: str, job_name: str, step_name: str | None
) -> list[dict[str, Any]]:
    if not isinstance(run_node.value, str):
        return []
    findings: list[dict[str, Any]] = []
    seen_on_line: set[tuple[int, str]] = set()
    for match in _EXPR_RE.finditer(run_node.value):
        expr_inner = match.group(1).strip()
        if not _UNTRUSTED_EVENT_RE.search(expr_inner):
            continue
        line_offset = run_node.value[: match.start()].count("\n")
        line_num = run_node.line + line_offset
        expr_text = _truncate(f"${{{{ {expr_inner} }}}}", MAX_EXPRESSION_CHARS)
        key = (line_num, expr_text)
        if key in seen_on_line:
            continue
        seen_on_line.add(key)
        meta: dict[str, Any] = {
            "job": _truncate(job_name, MAX_NAME_CHARS),
            "expression": expr_text,
        }
        if step_name:
            meta["step"] = _truncate(step_name, MAX_NAME_CHARS)
        findings.append(
            {
                "rule": "code.ci.script_injection",
                "family": "ci",
                "path": rel_path,
                "line": line_num,
                "detail": f"Untrusted event expression {expr_text} interpolated in run script.",
                "meta": meta,
            }
        )
    return findings


def _check_prt_checkout(
    step_map: dict[str, _Node],
    uses_node: _Node,
    rel_path: str,
    job_name: str,
    step_name: str | None,
) -> dict[str, Any] | None:
    with_node = step_map.get("with")
    if with_node is None or not isinstance(with_node.value, dict):
        return None
    ref_node = with_node.value.get("ref")
    repo_node = with_node.value.get("repository")
    ref_val = ref_node.value if ref_node is not None and isinstance(ref_node.value, str) else ""
    repo_val = repo_node.value if repo_node is not None and isinstance(repo_node.value, str) else ""
    unsafe_ref = bool(ref_val and _PR_HEAD_REF_RE.search(ref_val))
    unsafe_repo = bool(repo_val and _PR_HEAD_REF_RE.search(repo_val))
    if not (unsafe_ref or unsafe_repo):
        return None
    target_ref = ref_val if unsafe_ref else repo_val
    meta: dict[str, Any] = {
        "job": _truncate(job_name, MAX_NAME_CHARS),
        "ref": _truncate(target_ref, MAX_REF_CHARS),
    }
    if step_name:
        meta["step"] = _truncate(step_name, MAX_NAME_CHARS)
    return {
        "rule": "code.ci.pull_request_target_checkout",
        "family": "ci",
        "path": rel_path,
        "line": ref_node.line if (unsafe_ref and ref_node is not None) else uses_node.line,
        "detail": "pull_request_target workflow checks out untrusted pull request head code.",
        "meta": meta,
    }


def _scan_step(
    step_map: dict[str, _Node], *, rel_path: str, job_name: str, has_prt: bool
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    name_node = step_map.get("name")
    step_name = (
        name_node.value.strip()
        if name_node is not None and isinstance(name_node.value, str)
        else None
    )

    uses_node = step_map.get("uses")
    if uses_node is not None and isinstance(uses_node.value, str):
        uses_val = uses_node.value.strip()
        if _is_unpinned_third_party_action(uses_val):
            action = _truncate(uses_val, MAX_ACTION_CHARS)
            meta: dict[str, Any] = {
                "job": _truncate(job_name, MAX_NAME_CHARS),
                "action": action,
            }
            if step_name:
                meta["step"] = _truncate(step_name, MAX_NAME_CHARS)
            findings.append(
                {
                    "rule": "code.ci.unpinned_action",
                    "family": "ci",
                    "path": rel_path,
                    "line": uses_node.line,
                    "detail": f"Third-party action {action!r} is not pinned to a commit SHA.",
                    "meta": meta,
                }
            )
        if has_prt and _is_checkout_action(uses_val):
            prt_finding = _check_prt_checkout(step_map, uses_node, rel_path, job_name, step_name)
            if prt_finding is not None:
                findings.append(prt_finding)

    run_node = step_map.get("run")
    if run_node is not None:
        findings.extend(_check_step_run(run_node, rel_path, job_name, step_name))
    return findings


def scan_workflow(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Analyze one GitHub Actions workflow file and return normalized config finding dicts."""
    parsed = _YamlParser(text).parse()
    if parsed is None or not isinstance(parsed.value, dict):
        return []
    root: dict[str, _Node] = parsed.value
    jobs_node = root.get("jobs")
    jobs: dict[str, _Node] = (
        jobs_node.value if jobs_node is not None and isinstance(jobs_node.value, dict) else {}
    )
    has_prt = _has_pull_request_target(root.get("on"))
    findings = _check_permissions(root, jobs, rel_path)

    for job_name, job_node in jobs.items():
        if not isinstance(job_node.value, dict):
            continue
        job_map: dict[str, _Node] = job_node.value
        job_uses = job_map.get("uses")
        if (
            job_uses is not None
            and isinstance(job_uses.value, str)
            and _is_unpinned_third_party_action(job_uses.value)
        ):
            action = _truncate(job_uses.value.strip(), MAX_ACTION_CHARS)
            findings.append(
                {
                    "rule": "code.ci.unpinned_action",
                    "family": "ci",
                    "path": rel_path,
                    "line": job_uses.line,
                    "detail": f"Third-party workflow {action!r} is not pinned to a commit SHA.",
                    "meta": {"job": _truncate(job_name, MAX_NAME_CHARS), "action": action},
                }
            )
        steps_node = job_map.get("steps")
        if steps_node is None or not isinstance(steps_node.value, list):
            continue
        for step_node in steps_node.value:
            if isinstance(step_node, _Node) and isinstance(step_node.value, dict):
                findings.extend(
                    _scan_step(
                        step_node.value, rel_path=rel_path, job_name=job_name, has_prt=has_prt
                    )
                )
    return findings


def _extract_environment_name(env_node: _Node | None) -> str | None:
    if env_node is None:
        return None
    if isinstance(env_node.value, str):
        name = env_node.value.strip()
        return _truncate(name, MAX_ENV_NAME_CHARS) if name else None
    if isinstance(env_node.value, dict):
        name_node = env_node.value.get("name")
        if name_node is not None and isinstance(name_node.value, str):
            name = name_node.value.strip()
            return _truncate(name, MAX_ENV_NAME_CHARS) if name else None
    return None


def _deploy_action_slug(uses_value: str) -> str | None:
    ref = uses_value.strip()
    if not ref or ref.startswith(("./", "../", "docker://")):
        return None
    target = ref.split("@", 1)[0].strip()
    parts = [part for part in target.split("/") if part]
    if len(parts) < _MIN_ACTION_SEGMENTS:
        return None
    slug = f"{parts[0].lower()}/{parts[1].lower()}"
    if slug in _DEPLOY_ACTIONS:
        return _truncate(slug, MAX_DEPLOY_ACTION_CHARS)
    return None


def _collect_deploy_action(uses_node: _Node | None, actions: list[str]) -> None:
    if uses_node is None or not isinstance(uses_node.value, str):
        return
    slug = _deploy_action_slug(uses_node.value)
    if slug and slug not in actions and len(actions) < MAX_DEPLOY_ACTIONS_PER_JOB:
        actions.append(slug)


def extract_workflow_deploy_targets(rel_path: str, text: str) -> list[dict[str, Any]]:
    """Extract bounded CI deploy targets (job environments and curated deploy actions)."""
    parsed = _YamlParser(text).parse()
    if parsed is None or not isinstance(parsed.value, dict):
        return []
    jobs_node = parsed.value.get("jobs")
    if jobs_node is None or not isinstance(jobs_node.value, dict):
        return []

    targets: list[dict[str, Any]] = []
    bounded_path = _truncate(rel_path, MAX_INVENTORY_PATH_CHARS)
    for job_name, job_node in jobs_node.value.items():
        if not isinstance(job_node.value, dict):
            continue
        job_map: dict[str, _Node] = job_node.value
        env_name = _extract_environment_name(job_map.get("environment"))
        actions: list[str] = []
        _collect_deploy_action(job_map.get("uses"), actions)
        steps_node = job_map.get("steps")
        if steps_node is not None and isinstance(steps_node.value, list):
            for step_node in steps_node.value:
                if isinstance(step_node, _Node) and isinstance(step_node.value, dict):
                    _collect_deploy_action(step_node.value.get("uses"), actions)

        if env_name is None and not actions:
            continue
        entry: dict[str, Any] = {
            "path": bounded_path,
            "job": _truncate(job_name, MAX_NAME_CHARS),
            "actions": actions,
        }
        if env_name is not None:
            entry["environment"] = env_name
        targets.append(entry)
    return targets
