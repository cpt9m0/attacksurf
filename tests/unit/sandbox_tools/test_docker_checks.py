"""Unit tests for pure-stdlib Dockerfile checks (`sandbox_tools/docker_checks.py`, #95)."""

import json
import secrets
from pathlib import Path

import pytest

from attacksurf.sandbox_tools.docker_checks import (
    extract_dockerfile_inventory,
    is_dockerfile_path,
    scan_dockerfile,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "code_config"
PINNED_BASE = "python:3.15-slim@sha256:" + "a" * 64


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("Dockerfile", True),
        ("docker/Dockerfile.prod", True),
        ("services/api.Dockerfile", True),
        ("services/app.dockerfile", True),
        ("Containerfile", True),
        ("deploy/Containerfile.dev", True),
        (".dockerignore", False),
        ("Dockerfile.dockerignore", False),
        ("src/dockerfile_helper.py", False),
    ],
)
def test_is_dockerfile_path_matches_dockerfiles_and_containerfiles(
    path: str, expected: bool
) -> None:
    assert is_dockerfile_path(path) is expected


@pytest.mark.parametrize(
    ("fixture_dir", "expected_rule"),
    [
        ("docker_root_user", "code.docker.root_user"),
        ("docker_add_remote_url", "code.docker.add_remote_url"),
        ("docker_secret_in_env", "code.docker.secret_in_env"),
        ("docker_latest_tag", "code.docker.latest_tag"),
    ],
)
def test_rule_fixtures_trigger_only_their_expected_docker_rule(
    fixture_dir: str, expected_rule: str
) -> None:
    text = (FIXTURES / fixture_dir / "Dockerfile").read_text(encoding="utf-8")

    findings = scan_dockerfile("Dockerfile", text)

    assert [f["rule"] for f in findings] == [expected_rule]
    assert findings[0]["family"] == "docker"
    assert findings[0]["path"] == "Dockerfile"
    assert findings[0]["line"] >= 1


def test_clean_dockerfile_fixture_stays_silent() -> None:
    text = (FIXTURES / "clean" / "Dockerfile").read_text(encoding="utf-8")

    assert scan_dockerfile("Dockerfile", text) == []


def test_explicit_root_user_and_uid_zero_are_flagged_on_final_stage() -> None:
    for user_line in ("USER root", "USER 0:0"):
        text = f"FROM {PINNED_BASE}\nUSER 65532:65532\n{user_line}\n"
        findings = scan_dockerfile("Dockerfile", text)
        assert [f["rule"] for f in findings] == ["code.docker.root_user"]
        assert findings[0]["line"] == 3


def test_multistage_inherits_non_root_user_and_ignores_stage_alias_for_latest_tag() -> None:
    text = f"""
FROM {PINNED_BASE} AS base
USER 65532:65532

FROM base AS runtime
CMD ["python", "-V"]
"""
    assert scan_dockerfile("Dockerfile", text) == []


def test_untagged_image_and_registry_port_are_classified_correctly() -> None:
    text = """
FROM ubuntu
FROM localhost:5000/acme/service
FROM localhost:5000/acme/service:1.4.2
FROM scratch
USER 65532:65532
"""
    findings = scan_dockerfile("Dockerfile", text)

    assert [f["rule"] for f in findings] == ["code.docker.latest_tag", "code.docker.latest_tag"]
    assert [f["meta"]["image"] for f in findings] == ["ubuntu", "localhost:5000/acme/service"]


def test_add_remote_url_handles_json_form_flags_and_strips_credentials() -> None:
    text = f"""
FROM {PINNED_BASE}
ADD --chmod=0644 https://user:secretpass@example.com/app.tar.gz?token=abc /opt/
ADD ["http://downloads.example.org/file.bin", "/opt/file.bin"]
ADD local.tar.gz /opt/
USER 65532:65532
"""
    findings = scan_dockerfile("Dockerfile", text)

    assert [f["rule"] for f in findings] == [
        "code.docker.add_remote_url",
        "code.docker.add_remote_url",
    ]
    serialized = json.dumps(findings)
    assert "secretpass" not in serialized
    assert "token=abc" not in serialized
    assert findings[0]["meta"]["url"] == "https://example.com/app.tar.gz"
    assert findings[1]["meta"]["url"] == "http://downloads.example.org/file.bin"


def test_add_remote_url_redacts_credentials_when_url_parsing_fails() -> None:
    text = f"""
FROM {PINNED_BASE}
ADD https://user:***@example.com:99999/a.tar.gz /a.tar.gz
USER 65532:65532
"""
    findings = scan_dockerfile("Dockerfile", text)

    assert [f["rule"] for f in findings] == ["code.docker.add_remote_url"]
    serialized = json.dumps(findings)
    assert "secretpass" not in serialized
    assert "user:" not in serialized
    assert findings[0]["meta"]["url"] == "https://[redacted]"


def test_heredoc_body_lines_are_not_parsed_as_instructions() -> None:
    text = f"""
FROM {PINNED_BASE}
COPY <<EOF /tmp/example.txt
USER nobody
FROM scratch
EOF
USER root
"""
    findings = scan_dockerfile("Dockerfile", text)

    # Heredoc text is part of the COPY instruction: it must not change the effective user, and
    # the real `USER root` after the heredoc must still be reported.
    assert [f["rule"] for f in findings] == ["code.docker.root_user"]


def test_quoted_heredoc_like_text_does_not_hide_later_instructions() -> None:
    text = f"""
FROM {PINNED_BASE}
USER nobody
RUN echo "<<EOF"
USER root
"""
    findings = scan_dockerfile("Dockerfile", text)

    # A quoted shell string is not a Dockerfile heredoc, so later instructions must still be
    # analyzed (including a real final USER root).
    assert [f["rule"] for f in findings] == ["code.docker.root_user"]


def test_quoted_heredoc_delimiter_still_skips_body() -> None:
    text = f"""
FROM {PINNED_BASE}
COPY <<'EOF' /tmp/example.txt
USER nobody
EOF
"""
    findings = scan_dockerfile("Dockerfile", text)

    # A quoted delimiter is still a real Dockerfile heredoc: body lines must not change the
    # effective user, so a final stage without USER remains root.
    assert [f["rule"] for f in findings] == ["code.docker.root_user"]


def test_add_remote_url_json_form_with_leading_options() -> None:
    text = f"""
FROM {PINNED_BASE}
ADD --chmod=0644 ["https://example.com/app.tar.gz", "/opt/"]
USER 65532:65532
"""
    findings = scan_dockerfile("Dockerfile", text)

    assert [f["rule"] for f in findings] == ["code.docker.add_remote_url"]
    assert findings[0]["meta"]["url"] == "https://example.com/app.tar.gz"


def test_add_remote_url_with_checksum_is_not_flagged() -> None:
    text = f"""
FROM {PINNED_BASE}
ADD --checksum=sha256:{"a" * 64} https://example.com/archive.tar.gz /
ADD --chmod=0644 --checksum=sha256:{"b" * 64} ["https://example.com/app.tar.gz", "/opt/"]
ADD https://example.com/unverified.tar.gz /tmp/
USER 65532:65532
"""
    findings = scan_dockerfile("Dockerfile", text)

    assert [f["rule"] for f in findings] == ["code.docker.add_remote_url"]
    assert findings[0]["meta"]["url"] == "https://example.com/unverified.tar.gz"


def test_root_user_via_arg_or_env_substitution_is_flagged() -> None:
    arg_text = f"""
FROM {PINNED_BASE}
ARG UID=0
USER ${{UID}}
"""
    env_text = f"""
FROM {PINNED_BASE}
ENV USERNAME=root
USER $USERNAME
"""

    assert [f["rule"] for f in scan_dockerfile("Dockerfile", arg_text)] == ["code.docker.root_user"]
    assert [f["rule"] for f in scan_dockerfile("Dockerfile", env_text)] == ["code.docker.root_user"]


def test_secret_in_env_and_arg_never_leaks_raw_value_and_skips_placeholders_and_safe_names() -> (
    None
):
    raw_token = "AKIA" + "".join(
        secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)
    )
    raw_pw = "SuperSecret_" + secrets.token_hex(8)
    text = f"""
FROM {PINNED_BASE}
ARG API_KEY
ARG TOKEN_TTL=3600
ARG TRIVY_SHA256=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG SECRET_FILE=/run/secrets/api
ARG APP_SECRET=changeme
ARG DB_PASSWORD={raw_pw}
ENV UNRELATED_VAR={raw_token}
ENV RUNTIME_TOKEN=$BUILD_TOKEN
USER 65532:65532
"""
    findings = scan_dockerfile("Dockerfile", text)

    assert [(f["rule"], f["meta"]) for f in findings] == [
        ("code.docker.secret_in_env", {"instruction": "ARG", "variable": "DB_PASSWORD"}),
        ("code.docker.secret_in_env", {"instruction": "ENV", "variable": "UNRELATED_VAR"}),
    ]
    serialized = json.dumps(findings)
    assert raw_token not in serialized
    assert raw_pw not in serialized


def test_extract_dockerfile_inventory_keeps_final_stage_ports_and_executable_only() -> None:
    text = f"""
FROM {PINNED_BASE} AS builder
EXPOSE 9999
CMD ["make", "build"]

FROM {PINNED_BASE}
ARG APP_PORT=8080
EXPOSE $APP_PORT 8443/TCP 99999
ENTRYPOINT ["gunicorn", "app:create_app", "--bind", "0.0.0.0:8080", "--secret", "s3cr3t"]
CMD ["ignored-when-entrypoint-present"]
"""
    inv = extract_dockerfile_inventory("services/api/Dockerfile", text)
    assert inv == {
        "path": "services/api/Dockerfile",
        "exposed_ports": ["8080", "8443/tcp"],
        "command": "gunicorn",
    }
    assert "s3cr3t" not in json.dumps(inv)
    assert "9999" not in json.dumps(inv)

    shell_cmd_inv = extract_dockerfile_inventory(
        "Dockerfile.worker",
        f"FROM {PINNED_BASE}\nCMD API_KEY=secretvalue123 uvicorn main:app --port 8000\n",
    )
    assert shell_cmd_inv == {
        "path": "Dockerfile.worker",
        "exposed_ports": [],
        "command": "uvicorn",
    }
    assert "secretvalue123" not in json.dumps(shell_cmd_inv)
    assert (
        extract_dockerfile_inventory("Dockerfile.empty", f"FROM {PINNED_BASE}\nRUN echo hi\n")
        is None
    )


def test_extract_dockerfile_inventory_inherits_named_parent_stages() -> None:
    text = f"""
FROM {PINNED_BASE} AS base
EXPOSE 8000
ENTRYPOINT ["gunicorn", "app:create_app"]

FROM base AS runtime
USER 1000
"""
    inv = extract_dockerfile_inventory("Dockerfile", text)
    assert inv == {
        "path": "Dockerfile",
        "exposed_ports": ["8000"],
        "command": "gunicorn",
    }

    extended = f"""
FROM {PINNED_BASE} AS base
EXPOSE 8000
CMD ["flask", "run"]

FROM base AS worker
EXPOSE 9090
CMD ["celery", "-A", "app"]
"""
    worker_inv = extract_dockerfile_inventory("Dockerfile.worker", extended)
    assert worker_inv == {
        "path": "Dockerfile.worker",
        "exposed_ports": ["8000", "9090"],
        "command": "celery",
    }
