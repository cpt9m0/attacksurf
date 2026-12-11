"""Redaction of code-derived text before it leaves the process (ADR 0037, ADR 0041).

Every secret here is generated at test time: committed keys, even fake ones, trip gitleaks.
"""

import secrets
import string

import pytest

from attacksurf.ai.redaction import (
    ENTROPY_AMBIGUOUS_BITS,
    ENTROPY_REDACT_BITS,
    redact_snippet,
    redact_text,
    shannon_entropy,
)

_B32 = string.ascii_uppercase + "234567"
_ALNUM = string.ascii_letters + string.digits


def _rand(alphabet: str, length: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def aws_key() -> str:
    return "AKIA" + _rand(_B32, 16)


def github_token() -> str:
    return "ghp_" + _rand(_ALNUM, 36)


def slack_webhook() -> str:
    team, bot = _rand(_B32, 9), _rand(_B32, 9)
    return f"https://hooks.slack.com/services/T{team}/B{bot}/{_rand(_ALNUM, 24)}"


def stripe_key() -> str:
    return "sk_" + "live_" + _rand(_ALNUM, 24)


def gcp_key() -> str:
    return "AIza" + _rand(_ALNUM, 35)


def jwt() -> str:
    return "eyJ" + _rand(_ALNUM, 20) + "." + _rand(_ALNUM, 30) + "." + _rand(_ALNUM, 30)


def generic_token() -> str:
    # Mixed letters and digits, always: a pure-letter draw is not an entropy candidate.
    return _rand(_ALNUM, 38) + "7q"


def private_key_block() -> str:
    body = "\n".join(_rand(_ALNUM, 64) for _ in range(3))
    marker = "RSA PRIVATE KEY-----"
    return f"-----BEGIN {marker}\n{body}\n-----END {marker}"


SECRET_FACTORIES = (aws_key, github_token, slack_webhook, stripe_key, gcp_key, jwt, generic_token)


@pytest.mark.parametrize("factory", SECRET_FACTORIES, ids=lambda f: f.__name__)
def test_redact_text_removes_every_known_secret_shape(factory: object) -> None:
    secret = factory()  # type: ignore[operator]

    result = redact_text(f"client = Client({secret!r})  # prod")

    assert secret not in result.text
    assert "<redacted:" in result.text
    assert result.count >= 1


@pytest.mark.parametrize("factory", SECRET_FACTORIES, ids=lambda f: f.__name__)
def test_redact_snippet_removes_every_known_secret_shape(factory: object) -> None:
    secret = factory()  # type: ignore[operator]

    result = redact_snippet(f"def connect():\n    return Client({secret!r})\n")

    assert result is not None
    assert secret not in result.text


def test_redact_text_removes_private_key_blocks_and_orphan_ends() -> None:
    block = private_key_block()
    body_line = block.splitlines()[1]

    full = redact_text(f"KEY = '''{block}'''")
    orphan = redact_text(block.split("\n", 2)[2])  # a snippet that starts inside the block

    assert body_line not in full.text
    assert "<redacted:private_key>" in full.text
    assert "-----END" not in orphan.text


def test_redact_text_masks_assignments_but_keeps_the_name() -> None:
    value = "hunter" + _rand(string.ascii_lowercase, 6)

    result = redact_text(f'DB_PASSWORD = "{value}"\napi_key: {value}')

    assert value not in result.text
    assert 'DB_PASSWORD = "<redacted:assignment>"' in result.text
    assert "api_key: <redacted:assignment>" in result.text
    assert result.count == 2


@pytest.mark.parametrize(
    "code",
    [
        'password = request.form["password"]',
        "token = get_token()",
        "secret: null",
        "api_key = os.environ['API_KEY']",
    ],
)
def test_redact_text_leaves_reads_and_placeholders_alone(code: str) -> None:
    assert redact_text(code).text == code


def test_redact_text_keeps_already_masked_scanner_previews() -> None:
    preview = 'aws_key = "AKIA…WXYZ"'

    assert redact_text(preview).text == preview


def test_redact_text_masks_authorization_values() -> None:
    token = _rand(_ALNUM, 32)

    result = redact_text(f"curl -H 'X: Bearer {token}' https://api.example")

    assert token not in result.text
    assert "Bearer <redacted:authorization>" in result.text


def test_redact_text_masks_url_credentials_emails_and_home_paths() -> None:
    result = redact_text(
        "postgres://admin:s3cret@db.internal/app by alice@example.com in /Users/alice/src "
        "and /home/bob/app and C:\\Users\\carol\\repo"
    )

    assert "s3cret" not in result.text
    assert "postgres://<redacted:credentials>@db.internal/app" in result.text
    assert "alice@example.com" not in result.text
    assert "/Users/<redacted:user>/src" in result.text
    assert "/home/<redacted:user>/app" in result.text
    assert "carol" not in result.text


@pytest.mark.parametrize(
    "code",
    [
        'db.execute(f"SELECT * FROM users WHERE id = {user_id}")',
        "from attacksurf.services.triage_v2.handlers import run",
        "def sha256_digest_for_payload(data: bytes) -> str:",
        "src/app/http2_handlers/users_view_v3.py",
        "parseHttp2FrameHeader(buffer)",
        "ALLOWED_HOSTS_FOR_PRODUCTION_V2 = []",
    ],
)
def test_ordinary_code_and_paths_are_not_entropy_candidates(code: str) -> None:
    assert redact_text(code).text == code
    assert redact_snippet(code) is not None


def test_high_entropy_tokens_are_redacted() -> None:
    token = generic_token()
    assert shannon_entropy(token) >= ENTROPY_REDACT_BITS

    result = redact_text(f"value = call({token!r})")

    assert token not in result.text
    assert "<redacted:entropy>" in result.text


def test_ambiguous_entropy_drops_the_snippet_but_is_redacted_in_text() -> None:
    token = "a1b2c3d4" * 3  # 24 chars, 8 symbols equally often: exactly 3.0 bits per character
    assert ENTROPY_AMBIGUOUS_BITS <= shannon_entropy(token) < ENTROPY_REDACT_BITS

    assert redact_snippet(f"x = f({token!r})") is None
    assert token not in redact_text(f"x = f({token!r})").text


def test_low_entropy_tokens_stay() -> None:
    token = "a1" * 12
    assert shannon_entropy(token) < ENTROPY_AMBIGUOUS_BITS

    assert redact_snippet(token) is not None
    assert redact_text(token).text == token


def test_shannon_entropy_of_empty_and_uniform_strings() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)


def test_commit_shas_and_uuids_are_treated_as_secrets() -> None:
    sha = secrets.token_hex(20)

    assert sha not in redact_text(f"commit {sha}").text


@pytest.mark.parametrize(
    ("code", "secret", "expected_snippet"),
    [
        (
            'token = """orange-horse-battery-staple"""',
            "orange-horse-battery-staple",
            'token = """<redacted:assignment>"""',
        ),
        (
            "secret = '''lineone-secret\nlinetwo-secret'''",
            "linetwo-secret",
            "secret = '''<redacted:assignment>'''",
        ),
        (
            'api_key = r"""raw-secret-phrase"""',
            "raw-secret-phrase",
            'api_key = r"""<redacted:assignment>"""',
        ),
        (
            'token = """truncated-at-snippet-eof\nnextline',
            "truncated-at-snippet-eof",
            'token = """<redacted:assignment>"""',
        ),
        (
            r'secret = "foo\"bar-secret"',
            "bar-secret",
            'secret = "<redacted:assignment>"',
        ),
        (
            r"password = 'baz\'qux-secret'",
            "qux-secret",
            "password = '<redacted:assignment>'",
        ),
        (
            r"api_key = `tic\`secret-val`",
            "secret-val",
            "api_key = `<redacted:assignment>`",
        ),
        (
            r'token = """with\"\"\"escaped-triple"""',
            "escaped-triple",
            'token = """<redacted:assignment>"""',
        ),
        (
            'token: str = "typed-python-secret"',
            "typed-python-secret",
            'token: str = "<redacted:assignment>"',
        ),
        (
            'const token: string = "typed-ts-secret";',
            "typed-ts-secret",
            'const token: string = "<redacted:assignment>";',
        ),
        (
            'var token string = "typed-go-secret"',
            "typed-go-secret",
            'var token string = "<redacted:assignment>"',
        ),
    ],
)
def test_redact_text_masks_triple_quoted_escaped_and_typed_assignments(
    code: str, secret: str, expected_snippet: str
) -> None:
    result = redact_text(code)

    assert secret not in result.text
    assert result.text == expected_snippet
    assert result.count == 1


def test_short_triple_quoted_assignment_does_not_swallow_following_literal() -> None:
    code = 'token = """ab"""\nother = """keep me"""'

    assert redact_text(code).text == code


def test_typed_optional_none_assignment_is_not_redacted() -> None:
    code = "password: str | None = None"

    assert redact_text(code).text == code


def test_literal_with_redacted_prefix_and_extra_secret_is_still_redacted() -> None:
    code = 'token = """<redacted:token>-extra-secret"""'

    result = redact_text(code)

    assert "extra-secret" not in result.text
    assert result.text == 'token = """<redacted:assignment>"""'
    assert result.count == 1
