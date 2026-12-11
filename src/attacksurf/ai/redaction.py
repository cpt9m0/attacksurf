"""Redaction of code-derived text before it reaches an LLM provider (ADR 0037, ADR 0041).

Everything taken from a repository — snippets, file paths, scanner messages, evidence strings —
passes through here in the code that builds the triage payload, never in a prompt template, so a
new prompt cannot skip it. Pure functions: no I/O, no logging, and the redacted values are never
returned or kept, only how many were replaced.

Two layers:

- Known shapes: private-key blocks, cloud and SaaS tokens, JWTs, `Authorization` values, URL
  credentials, `secret = "value"` assignments, home directories and email addresses. Each hit is
  replaced in place with `<redacted:kind>`.
- High-entropy tokens: at least 20 characters over `[A-Za-z0-9+/=_-]` that mix letters and digits
  and don't read as identifiers or paths. Shannon entropy of at least 3.5 bits per character is
  redacted. The 3.0 to 3.5 band is ambiguous: `redact_snippet` drops the whole snippet instead of
  guessing, so an unknown credential format fails closed.
"""

import math
import re
from collections import Counter
from dataclasses import dataclass

ENTROPY_MIN_LENGTH = 20
ENTROPY_REDACT_BITS = 3.5
ENTROPY_AMBIGUOUS_BITS = 3.0
# What an identifier or path part looks like (ADR 0041): parts this short are always fine, words
# are at least this long, and numbers are few and short (`v2`, `http2`, `sha256`).
_SHORT_PART = 3
_MIN_WORD = 2
_MAX_NUMBERS = 2
_MAX_NUMBER_DIGITS = 3


@dataclass(frozen=True)
class Redaction:
    """Redacted text and the number of values replaced; the values themselves are gone."""

    text: str
    count: int


def mark(kind: str) -> str:
    return f"<redacted:{kind}>"


_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.IGNORECASE,
)
# A snippet can start inside a key block: everything up to its END line is key material.
_PEM_ORPHAN_END = re.compile(r"\A[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
_URL_CREDENTIALS = re.compile(
    r"(?P<keep>[a-z][a-z0-9+.-]*://)(?:[^/\s:@]+(?::[^/\s@]*)?|:[^/\s@]+)@", re.IGNORECASE
)
_SLACK_WEBHOOK = re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}")
_KNOWN_TOKEN = re.compile(
    r"\b(?:"
    r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|gl(?:pat|rt|dt|cbt|ptt)-[A-Za-z0-9_-]{16,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}"
    r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|sk-ant-[A-Za-z0-9_-]{16,}"
    r"|sk-(?:proj-)?[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{36}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r")"
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_AUTH_VALUE = re.compile(r"(?P<keep>\b(?:Bearer|Basic|Token)\s+)[A-Za-z0-9._~+/=-]{8,}", re.I)
_ASSIGNMENT = re.compile(
    r"(?P<keep>(?i:\b[a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key"
    r"|auth|credential|private[_-]?key|client[_-]?secret|db[_-]?pass)[a-z0-9_.-]*)"
    r"['\"`]?"
    # Optional type annotation (`token: str = ...` in Python/TS, `var token string = ...` in Go).
    r"(?::\s*[A-Za-z_][\w.\[\]*<>| ?]{0,40}\s*="
    r"|(?:[ \t]+[A-Za-z_][\w.\[\]*<>]{0,40})?\s*(?::=|=>|[:=]))\s*)"
    r"(?:(?P<prefix>[rRbBuUfF]{0,2})(?:"
    # Triple-quoted and backtick literals may span lines or be truncated at snippet EOF (`\Z`).
    # Disjoint branches (`\\[\s\S]` vs non-backslash) prevent exponential backtracking.
    r'"""(?P<tdq>(?:\\[\s\S]|(?!""")[^\\]){4,})(?:"""|\Z)'
    r"|'''(?P<tsq>(?:\\[\s\S]|(?!''')[^\\]){4,})(?:'''|\Z)"
    r'|"(?P<dq>(?:\\.|[^"\\\n]){4,})"'
    r"|'(?P<sq>(?:\\.|[^'\\\n]){4,})'"
    r"|`(?P<bq>(?:\\[\s\S]|[^`\\]){4,})(?:`|\Z)"
    r")"
    # Unquoted (YAML, .env, shell): a call, index or attribute read is code, not a value.
    r"|(?P<bare>[^\s'\"`,;()\[\]{}<>]{4,})(?![(\[.\w]))"
)
_QUOTE_GROUPS: tuple[tuple[str, str], ...] = (
    ("tdq", '"""'),
    ("tsq", "'''"),
    ("dq", '"'),
    ("sq", "'"),
    ("bq", "`"),
)
_ALREADY_REDACTED = re.compile(r"^(?:\[redacted\]|<redacted:[a-z_]+>|[^…\s]{0,6}…[^…\s]{2,6})$")
_HOME_PATH = re.compile(r"(?P<keep>/home/|/Users/|\b[A-Za-z]:\\Users\\)[^/\\\s'\"`]+")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")

_BARE_NON_SECRETS = frozenset({"none", "null", "nil", "true", "false", "undefined", "changeme"})

_CANDIDATE = re.compile(rf"[A-Za-z0-9+/=_-]{{{ENTROPY_MIN_LENGTH},}}")
# Parts of identifiers and paths split into words, acronyms and short numbers.
_CHUNK = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")
_PART_SPLIT = re.compile(r"[/_.=+-]+")


def redact_text(text: str) -> Redaction:
    """`text` with every known secret shape and high-entropy token replaced.

    Ambiguous-entropy tokens are replaced too: outside a snippet there is no snippet to drop.
    """
    redacted, count = _redact_patterns(text)
    redacted, entropy_count, _ = _redact_entropy(redacted, redact_ambiguous=True)
    return Redaction(redacted, count + entropy_count)


def redact_snippet(text: str) -> Redaction | None:
    """`text` redacted like `redact_text`, or None when an ambiguous token means drop it."""
    redacted, count = _redact_patterns(text)
    redacted, entropy_count, ambiguous = _redact_entropy(redacted, redact_ambiguous=False)
    if ambiguous:
        return None
    return Redaction(redacted, count + entropy_count)


def shannon_entropy(token: str) -> float:
    """Bits per character of `token`'s character distribution."""
    if not token:
        return 0.0
    length = len(token)
    return -sum((n / length) * math.log2(n / length) for n in Counter(token).values())


def _redact_patterns(text: str) -> tuple[str, int]:
    total = 0

    def sub(pattern: re.Pattern[str], kind: str, value: str) -> str:
        nonlocal total
        result, count = pattern.subn(mark(kind), value)
        total += count
        return result

    def sub_keep(pattern: re.Pattern[str], kind: str, value: str, suffix: str = "") -> str:
        nonlocal total

        def replace(match: re.Match[str]) -> str:
            nonlocal total
            total += 1
            return match.group("keep") + mark(kind) + suffix

        return pattern.sub(replace, value)

    def sub_assignment(value: str) -> str:
        nonlocal total

        def replace(match: re.Match[str]) -> str:
            nonlocal total
            bare = match.group("bare")
            if bare is not None:
                if bare.lower() in _BARE_NON_SECRETS or bare.startswith("<"):
                    return match.group(0)
                total += 1
                return f"{match.group('keep')}{mark('assignment')}"
            for group_name, quote in _QUOTE_GROUPS:
                quoted = match.group(group_name)
                if quoted is not None:
                    if _is_redacted(quoted):
                        return match.group(0)
                    total += 1
                    prefix = match.group("prefix") or ""
                    return f"{match.group('keep')}{prefix}{quote}{mark('assignment')}{quote}"
            return match.group(0)

        return _ASSIGNMENT.sub(replace, value)

    text = sub(_PEM_BLOCK, "private_key", text)
    text = sub(_PEM_ORPHAN_END, "private_key", text)
    text = sub_keep(_URL_CREDENTIALS, "credentials", text, "@")
    text = sub(_SLACK_WEBHOOK, "slack_webhook", text)
    text = sub(_KNOWN_TOKEN, "token", text)
    text = sub(_JWT, "jwt", text)
    text = sub_keep(_AUTH_VALUE, "authorization", text)
    text = sub_assignment(text)
    text = sub_keep(_HOME_PATH, "user", text)
    text = sub(_EMAIL, "email", text)
    return text, total


def _redact_entropy(text: str, *, redact_ambiguous: bool) -> tuple[str, int, bool]:
    count = 0
    ambiguous = False

    def replace(match: re.Match[str]) -> str:
        nonlocal count, ambiguous
        token = match.group(0)
        if not _is_candidate(token):
            return token
        bits = shannon_entropy(token)
        if bits >= ENTROPY_REDACT_BITS or (redact_ambiguous and bits >= ENTROPY_AMBIGUOUS_BITS):
            count += 1
            return mark("entropy")
        if bits >= ENTROPY_AMBIGUOUS_BITS:
            ambiguous = True
        return token

    return _CANDIDATE.sub(replace, text), count, ambiguous


def _is_candidate(token: str) -> bool:
    has_letter = any(char.isalpha() for char in token)
    has_digit = any(char.isdigit() for char in token)
    return has_letter and has_digit and not _is_identifier_like(token)


def _is_identifier_like(token: str) -> bool:
    # `src/app/v2/handlers`, `sha256_digest_for_payload`, `parseHttp2Frame`: words, not keys.
    parts = [part for part in _PART_SPLIT.split(token) if part]
    return bool(parts) and all(len(part) <= _SHORT_PART or _is_wordlike(part) for part in parts)


def _is_wordlike(part: str) -> bool:
    # Random keys break into one-letter chunks (`Zx9kQ2` -> Zx, 9, k, Q, 2); names don't.
    chunks = _CHUNK.findall(part)
    if "".join(chunks) != part:
        return False
    numbers = [chunk for chunk in chunks if chunk.isdigit()]
    words = [chunk for chunk in chunks if not chunk.isdigit()]
    return (
        all(len(word) >= _MIN_WORD for word in words)
        and len(numbers) <= _MAX_NUMBERS
        and all(len(number) <= _MAX_NUMBER_DIGITS for number in numbers)
    )


def _is_redacted(value: str) -> bool:
    # Scanner evidence is already masked (`AKIA…WXYZ`, `[redacted]`); masking it again hides
    # nothing and costs the model the hint. Anything with extra unmasked text is still redacted.
    return bool(_ALREADY_REDACTED.fullmatch(value.strip()))
