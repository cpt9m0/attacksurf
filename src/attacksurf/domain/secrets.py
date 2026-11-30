"""Secret-hashing port: keys unkeyed secret digests per organization (ADR 0035, #212)."""

from typing import Protocol
from uuid import UUID

from attacksurf.domain.jobs import JobError


class SecretHashError(JobError):
    """Secret hashing is unconfigured or received an invalid digest."""


class SecretHasher(Protocol):
    def key_hash(self, org_id: UUID, sha256_hex: str) -> str:
        """Return the 64-char hex HMAC-SHA256 for `(org_id, sha256_hex)`."""
        ...


class UnconfiguredSecretHasher:
    """Processes without `APP_ENCRYPTION_KEY`: fail closed rather than emit unkeyed hashes."""

    def key_hash(self, org_id: UUID, sha256_hex: str) -> str:
        del org_id, sha256_hex
        raise SecretHashError("Secret hashing is not configured.")
