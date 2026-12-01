"""Pure domain tests for GitHub App state, URLs, repo normalization, tokens, and webhooks."""

import hashlib
import hmac
from datetime import UTC, datetime

import pytest

from attacksurf.domain.assets import InvalidAssetValue
from attacksurf.domain.github_app import (
    STATE_TTL_SECONDS,
    GitHubApiError,
    GitHubAppError,
    GitHubStateError,
    InstallationToken,
    OAuthUserToken,
    RepoFetchCredentials,
    github_install_url,
    github_repo_asset_value,
    new_install_state,
    validate_app_slug,
    verify_install_state,
    verify_webhook_signature,
)


def test_state_generation_and_verification() -> None:
    state = new_install_state()
    assert len(state) >= 32
    verify_install_state(state, state, issued_at=1000, now=1000 + STATE_TTL_SECONDS)


@pytest.mark.parametrize(
    ("expected", "received", "issued_at", "now"),
    [
        (None, "a" * 43, 1000, 1010),
        ("a" * 43, None, 1000, 1010),
        ("a" * 43, "b" * 43, 1000, 1010),
        ("short", "short", 1000, 1010),
        ("a" * 43, "a" * 43, None, 1010),
        ("a" * 43, "a" * 43, 1000, 1000 + STATE_TTL_SECONDS + 1),
        ("a" * 43, "a" * 43, 1000, 999),
    ],
)
def test_state_verification_rejects_forged_missing_or_expired(
    expected: str | None, received: str | None, issued_at: int | None, now: int
) -> None:
    with pytest.raises(GitHubStateError):
        verify_install_state(expected, received, issued_at=issued_at, now=now)


def test_github_install_url_validates_slug_and_state() -> None:
    state = new_install_state()
    assert (
        github_install_url("Attacksurf-Dev", state)
        == f"https://github.com/apps/attacksurf-dev/installations/new?state={state}"
    )

    with pytest.raises(GitHubApiError):
        validate_app_slug("evil.example/path")
    with pytest.raises(GitHubApiError):
        validate_app_slug("-bad-slug")
    with pytest.raises(GitHubStateError):
        github_install_url("attacksurf-dev", "too-short")


def test_github_repo_asset_value_normalizes_and_rejects_bad_paths() -> None:
    assert github_repo_asset_value("Acme-Corp/Payments-API") == "github.com/Acme-Corp/Payments-API"
    assert github_repo_asset_value("acme/app.git") == "github.com/acme/app"

    with pytest.raises(GitHubAppError):
        github_repo_asset_value("just-one-segment")
    with pytest.raises(GitHubAppError):
        github_repo_asset_value("a/b/c")
    with pytest.raises(InvalidAssetValue):
        github_repo_asset_value("../etc")


def test_installation_token_and_credentials_mask_token_in_repr_and_str() -> None:
    secret_val = "ephemeral-secret-token-value"
    tok = InstallationToken(token=secret_val, expires_at=datetime(2026, 12, 1, 22, 0, tzinfo=UTC))
    oauth_tok = OAuthUserToken(token=secret_val)
    creds = RepoFetchCredentials(
        token=tok, installation_id=42, full_name="acme/app", default_branch="main"
    )

    assert secret_val not in repr(tok)
    assert secret_val not in str(tok)
    assert secret_val not in repr(oauth_tok)
    assert secret_val not in str(oauth_tok)
    assert secret_val not in repr(creds)
    assert secret_val not in str(creds)
    assert "***" in repr(tok)


def test_webhook_signature_verification() -> None:
    secret = "webhook-secret-key"
    payload = b'{"action":"deleted"}'
    digest = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()

    assert verify_webhook_signature(secret, payload, digest) is True
    assert verify_webhook_signature(secret, payload, digest.upper()) is True
    assert verify_webhook_signature(secret, b'{"action":"tampered"}', digest) is False
    assert verify_webhook_signature("wrong-secret", payload, digest) is False
    assert verify_webhook_signature(secret, payload, None) is False
    assert verify_webhook_signature(secret, payload, "sha1=" + "0" * 40) is False
    assert verify_webhook_signature("", payload, digest) is False
