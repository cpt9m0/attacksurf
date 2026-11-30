"""Unit tests for per-org secret hashing (`SecretHasher` and `workers.runtime.secret_hasher`)."""

import hashlib
import hmac
from base64 import urlsafe_b64encode
from uuid import uuid4

import pytest
from pydantic import SecretStr

from attacksurf.domain.secrets import SecretHashError, UnconfiguredSecretHasher
from attacksurf.infra.crypto import HmacSecretHasher
from attacksurf.workers import runtime
from tests.helpers import make_settings

SAMPLE_SHA256 = hashlib.sha256(b"fake-secret-value").hexdigest()


def test_hmac_secret_hasher_is_deterministic_and_org_scoped() -> None:
    hasher = HmacSecretHasher(b"k" * 32)
    org_a = uuid4()
    org_b = uuid4()

    digest_a1 = hasher.key_hash(org_a, SAMPLE_SHA256)
    digest_a2 = hasher.key_hash(org_a, SAMPLE_SHA256)
    digest_b = hasher.key_hash(org_b, SAMPLE_SHA256)

    assert digest_a1 == digest_a2
    assert len(digest_a1) == 64
    assert digest_a1 != SAMPLE_SHA256
    assert digest_a1 != digest_b


def test_hmac_secret_hasher_rejects_bad_app_key_and_invalid_hex() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        HmacSecretHasher(b"short")

    hasher = HmacSecretHasher(b"k" * 32)
    org_id = uuid4()
    for bad in ("", "abcd", "Z" * 64, SAMPLE_SHA256.upper()):
        with pytest.raises(SecretHashError, match="Invalid secret digest"):
            hasher.key_hash(org_id, bad)


def test_unconfigured_secret_hasher_fails_closed() -> None:
    with pytest.raises(SecretHashError, match="not configured"):
        UnconfiguredSecretHasher().key_hash(uuid4(), SAMPLE_SHA256)


def test_worker_runtime_secret_hasher_tracks_app_encryption_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime.secret_hasher.cache_clear()
    try:
        monkeypatch.setattr(runtime, "settings", lambda: make_settings(app_encryption_key=None))
        assert isinstance(runtime.secret_hasher(), UnconfiguredSecretHasher)

        raw_key = b"a" * 32
        encoded = urlsafe_b64encode(raw_key).decode("ascii")
        runtime.secret_hasher.cache_clear()
        monkeypatch.setattr(
            runtime,
            "settings",
            lambda: make_settings(app_encryption_key=SecretStr(encoded)),
        )
        hasher = runtime.secret_hasher()
        assert isinstance(hasher, HmacSecretHasher)
        org_id = uuid4()
        assert (
            hasher.key_hash(org_id, SAMPLE_SHA256)
            == hmac.new(
                hasher._key, org_id.bytes + bytes.fromhex(SAMPLE_SHA256), hashlib.sha256
            ).hexdigest()
        )
    finally:
        runtime.secret_hasher.cache_clear()
