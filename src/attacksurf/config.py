"""Typed application settings, read from environment variables and `.env`."""

import base64
import binascii
import importlib.metadata
import ipaddress
import secrets
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Literal, Self
from urllib.parse import urlsplit

import idna
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pydantic import Field, PrivateAttr, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from attacksurf.domain.git_fetch import (
    DEFAULT_REPO_FETCH_TIMEOUT_SECONDS,
    DEFAULT_REPO_HISTORY_DEPTH,
    MAX_REPO_FETCH_TIMEOUT_SECONDS,
    MAX_REPO_HISTORY_DEPTH,
)
from attacksurf.domain.llm import ProviderKind
from attacksurf.domain.scans import ScanScheduleDefault
from attacksurf.domain.scope import is_blocked_address

MIN_PROD_SECRET_KEY_LENGTH = 32
# Values that appear in docs/examples; using one in prod means a publicly known signing key.
_PLACEHOLDER_SECRET_KEYS = frozenset({"change-me", "changeme", "secret", "dev", "test"})
# Below the proxy's 900 s wait timeout, so the launcher's own kill always fires first.
SANDBOX_MAX_WALL_TIME_SECONDS = 840
APP_ENCRYPTION_KEY_BYTES = 32
# ADR 0017's extraction cap: a larger artifact could never be analysed.
ARTIFACT_MAX_BYTES_CEILING = 512 * 1024**2
DEFAULT_SCANNER_CONTACT_URL = "https://github.com/cpt9m0/attacksurf"


def _decode_app_key(value: str, *, setting: str = "APP_ENCRYPTION_KEY") -> bytes:
    """Bytes of an app encryption key; the error never repeats the value."""
    try:
        key = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        key = b""
    if len(key) != APP_ENCRYPTION_KEY_BYTES:
        raise ValueError(f"{setting} must be URL-safe base64 of exactly 32 bytes")
    return key


def _parse_old_app_keys(raw: str) -> tuple[bytes, ...]:
    parts = [part.strip() for part in raw.split(",") if part.strip()]
    return tuple(_decode_app_key(part, setting="APP_ENCRYPTION_OLD_KEYS") for part in parts)


def _normalize_github_private_key_pem(raw: str) -> str:
    """Normalize literal `\\n` escapes and verify a valid RSA PEM private key without echoing it."""
    normalized = raw.strip().replace("\\r\\n", "\n").replace("\\n", "\n").strip()
    try:
        loaded = load_pem_private_key(normalized.encode("utf-8"), password=None)
    except (TypeError, ValueError):
        raise ValueError("GITHUB_APP_PRIVATE_KEY must be a valid unencrypted RSA PEM key") from None
    if not isinstance(loaded, RSAPrivateKey):
        raise ValueError("GITHUB_APP_PRIVATE_KEY must be an RSA private key")
    return normalized


def _validate_http_url(value: str | None, *, setting: str) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    message = f"{setting} must be an http:// or https:// URL with a host"
    try:
        parts = urlsplit(cleaned)
        parts.port  # noqa: B018 - raises ValueError on an invalid port
    except ValueError:
        raise ValueError(message) from None
    valid = (
        parts.scheme in ("http", "https")
        and bool(parts.hostname)
        and parts.username is None
        and parts.password is None
        and not parts.query
        and not parts.fragment
    )
    if not valid:
        raise ValueError(message)
    return cleaned.rstrip("/")


def _normalize_allowed_host(raw: str) -> str:
    candidate = raw.strip()
    if not candidate:
        return ""
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    stripped = candidate.removesuffix(".")
    try:
        return idna.encode(stripped, uts46=True).decode("ascii").removesuffix(".")
    except idna.IDNAError:
        return stripped.lower()


class Settings(BaseSettings):
    # hide_input_in_errors: a rejected value (a key, a URL with a password) must not be printed
    # by the startup error.
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
        hide_input_in_errors=True,
    )

    env: Literal["dev", "test", "prod"] = "dev"
    secret_key: SecretStr = SecretStr("")
    log_level: str = "INFO"

    # URLs can embed passwords, so they are secrets too; unwrap only where connecting.
    # Defaults match the local Docker Compose services (#3); used from #4 / #10 on.
    database_url: SecretStr = SecretStr(
        "postgresql+psycopg://attacksurf:attacksurf@localhost:5432/attacksurf"
    )
    redis_url: SecretStr = SecretStr("redis://localhost:6379/0")

    # DNS resolution (#16). Public recursive resolvers only; comma-separated in env.
    dns_resolvers: str = "1.1.1.1,8.8.8.8"
    dns_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    dns_lifetime_seconds: float = Field(default=5.0, gt=0, le=60)
    dns_max_concurrency: int = Field(default=20, ge=1, le=100)
    # Optional offline ip2asn TSV (start end asn country org); empty disables enrichment.
    ip_asn_db_path: str | None = None

    # Auth (#7). With signup off, only the very first user can still sign up (instance admin).
    allow_signup: bool = True
    session_lifetime_hours: int = Field(default=12, ge=1, le=720)
    # Scans UI (#21): per-org hourly quota for starting scans of one profile. Upload scans
    # (#87, #101) use their own profiles and their own limiter, so they don't consume this.
    scan_max_starts_per_hour: int = Field(
        default=10, ge=1, le=1000
    )  # Reverse proxies in front of the app. Count trusted hops, not components: Caddy alone = 1;
    # Cloudflare Tunnel -> Caddy = 1 (cloudflared is not a proxy hop, Cloudflare is); Cloudflare
    # proxying to Caddy directly = 2. Decides which X-Forwarded-For entry is the client IP for
    # rate limiting; leave 0 when the app is reached directly.
    proxy_count: int = Field(default=0, ge=0, le=5)

    # New root registrations only: a saved per-root schedule always wins (#27).
    scan_default_frequency: ScanScheduleDefault = "weekly"

    # Instance LLM config (ADR 0019): orgs without their own key use it, capped (#24). Model
    # names come only from config, so there is no default; no key or no model means AI is off.
    llm_provider: ProviderKind = ProviderKind.ANTHROPIC
    llm_model: str | None = None
    llm_base_url: SecretStr | None = None
    llm_api_key: SecretStr | None = None
    llm_monthly_instance_token_budget: int = Field(default=500_000, ge=0)
    # Also send `info` findings to AI triage (#25, ADR 0029); off to save tokens.
    llm_triage_include_info: bool = False
    # Comma-separated exact hostnames (e.g. localhost,ollama.internal) permitted for self-hosted
    # org LLM base URLs, bypassing the public-HTTPS SSRF guard.
    llm_allowed_base_hosts: str = ""

    # Wraps data keys for encryption at rest (ADR 0028) and org LLM API keys (#24). Unset:
    # artifact storage and org API key saving refuse to write/read (deleting still works).
    app_encryption_key: SecretStr | None = None
    # Comma-separated rotated keys (URL-safe base64 of 32 bytes) kept for decrypting older keys.
    app_encryption_old_keys: SecretStr | None = None
    artifact_max_bytes: int = Field(default=256 * 1024**2, ge=1, le=ARTIFACT_MAX_BYTES_CEILING)
    # 0: delete once analysis completes (never analysed: after 24 h).
    artifact_retention_hours: int = Field(default=0, ge=0, le=720)
    artifact_org_quota_bytes: int = Field(default=2 * 1024**3, ge=1, le=1024**4)
    # Ciphertext only. Never inside `sandbox_artifact_root`, which the sandbox launcher mounts
    # from and where the plaintext for one run is staged.
    artifact_store_root: str = "/var/lib/attacksurf/artifact-store"
    # Plaintext staging root. Only the path shape is checked here; the worker, launcher and proxy
    # additionally refuse a symlink, a foreign owner or group/other write at start-up
    # (`sandbox_staging`, #214).
    sandbox_artifact_root: str = "/var/lib/attacksurf/artifacts"
    # Sandboxed analysis (ADR 0016, #84): the launcher workers ask to run analyzers. Unset means
    # every sandbox request is refused. May embed credentials, so it is a secret.
    sandbox_launcher_url: SecretStr | None = None

    # Email notifications (#28, ADR 0032): SMTP_HOST unset disables outbound email cleanly.
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_user: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from: str = "noreply@attacksurf.local"
    smtp_tls: Literal["starttls", "ssl", "none"] = "starttls"
    smtp_timeout_seconds: float = Field(default=15.0, gt=0, le=60)
    # Optional base URL for links in notification emails (e.g. https://attacksurf.example).
    app_base_url: str | None = None

    # Active scans (#70, ADR 0033): disabled by default until explicitly enabled by the operator.
    active_scans_enabled: bool = False
    active_target_rate_limit_rps: float = Field(default=2.0, gt=0.0, le=10.0)
    active_target_rate_limit_burst: int = Field(default=5, ge=1, le=20)
    active_target_max_concurrency: int = Field(default=2, ge=1, le=5)
    scanner_contact_url: str | None = None

    # Optional error tracking (#29). SENTRY_DSN unset keeps Sentry disabled.
    sentry_dsn: SecretStr | None = None
    sentry_environment: str | None = None
    sentry_release: str | None = None
    sentry_traces_sample_rate: float = Field(default=0.0, ge=0.0, le=1.0)

    # Vulnerability intelligence sync (#74): optional NVD API key for higher request quotas.
    nvd_api_key: SecretStr | None = None
    # Offline OSV vulnerability database volume root (#93, ADR 0018): writable by worker-passive,
    # mounted read-only at /data/osv inside the osv-scanner sandbox.
    osv_db_root: str = "/var/lib/attacksurf/osv"

    # GitHub App integration (#90): optional private repository import and webhook verification.
    github_app_id: str | None = None
    github_app_private_key: SecretStr | None = None
    github_app_client_id: str | None = None
    github_app_client_secret: SecretStr | None = None
    github_webhook_secret: SecretStr | None = None

    # Public/authenticated repository fetches (#88, ADR 0017): shallow depth and wall-clock timeout.
    repo_history_depth: int = Field(
        default=DEFAULT_REPO_HISTORY_DEPTH, ge=1, le=MAX_REPO_HISTORY_DEPTH
    )
    repo_fetch_timeout: int = Field(
        default=DEFAULT_REPO_FETCH_TIMEOUT_SECONDS, ge=1, le=MAX_REPO_FETCH_TIMEOUT_SECONDS
    )

    _secret_key_generated: bool = PrivateAttr(default=False)

    @model_validator(mode="after")
    def _require_secret_key(self) -> Self:
        key = self.secret_key.get_secret_value()
        if self.env == "prod":
            if len(key) < MIN_PROD_SECRET_KEY_LENGTH or key.lower() in _PLACEHOLDER_SECRET_KEYS:
                raise ValueError(
                    f"SECRET_KEY must be set to a random value of at least "
                    f"{MIN_PROD_SECRET_KEY_LENGTH} characters when ENV=prod"
                )
            return self
        if not key:
            # Dev/test only: an ephemeral key means sessions reset on every restart.
            self.secret_key = SecretStr(secrets.token_urlsafe(32))
            self._secret_key_generated = True
        return self

    @field_validator(
        "ip_asn_db_path",
        "sentry_environment",
        "sentry_release",
        "github_app_client_id",
    )
    @classmethod
    def _empty_optional_str(cls, value: str | None) -> str | None:
        return value.strip() or None if isinstance(value, str) else value

    @field_validator("nvd_api_key", "github_app_client_secret", "github_webhook_secret")
    @classmethod
    def _empty_optional_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        cleaned = value.get_secret_value().strip()
        if not cleaned:
            return None
        return value if cleaned == value.get_secret_value() else SecretStr(cleaned)

    @field_validator("github_app_id")
    @classmethod
    def _validate_github_app_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not cleaned.isascii() or not cleaned.isdigit() or int(cleaned) <= 0:
            raise ValueError("GITHUB_APP_ID must be a positive integer")
        return cleaned

    @field_validator("github_app_private_key")
    @classmethod
    def _validate_github_app_private_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value().strip()
        if not raw:
            return None
        normalized = _normalize_github_private_key_pem(raw)
        return value if normalized == value.get_secret_value() else SecretStr(normalized)

    @field_validator("sentry_dsn")
    @classmethod
    def _validate_sentry_dsn(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value().strip()
        if not raw:
            return None
        message = "SENTRY_DSN must be an http:// or https:// Sentry DSN URL"
        try:
            parts = urlsplit(raw)
            parts.port  # noqa: B018 - raises ValueError for an invalid port
        except ValueError:
            raise ValueError(message) from None
        valid = (
            parts.scheme in ("http", "https")
            and bool(parts.hostname)
            and parts.path not in ("", "/")
            and not parts.query
            and not parts.fragment
        )
        if not valid:
            raise ValueError(message)
        return value if raw == value.get_secret_value() else SecretStr(raw)

    @field_validator("smtp_host", "smtp_user")
    @classmethod
    def _empty_smtp_str(cls, value: str | None) -> str | None:
        return value.strip() or None if isinstance(value, str) else value

    @field_validator("smtp_from")
    @classmethod
    def _validate_smtp_from(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ch in cleaned for ch in ("\r", "\n")):
            raise ValueError("SMTP_FROM must be a single-line email address")
        local, sep, domain = cleaned.partition("@")
        if not sep or not local or not domain or any(ch.isspace() for ch in cleaned):
            raise ValueError("SMTP_FROM must be a valid email address")
        return cleaned

    @field_validator("app_base_url")
    @classmethod
    def _validate_app_base_url(cls, value: str | None) -> str | None:
        return _validate_http_url(value, setting="APP_BASE_URL")

    @field_validator("scanner_contact_url")
    @classmethod
    def _validate_scanner_contact_url(cls, value: str | None) -> str | None:
        return _validate_http_url(value, setting="SCANNER_CONTACT_URL")

    @field_validator("app_encryption_key")
    @classmethod
    def _check_app_encryption_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            _decode_app_key(value.get_secret_value())
        return value

    @field_validator("app_encryption_old_keys")
    @classmethod
    def _check_app_encryption_old_keys(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        if not _parse_old_app_keys(value.get_secret_value()):
            return None
        return value

    @model_validator(mode="after")
    def _validate_artifacts(self) -> Self:
        if self.artifact_org_quota_bytes < self.artifact_max_bytes:
            raise ValueError("ARTIFACT_ORG_QUOTA_BYTES must be at least ARTIFACT_MAX_BYTES")
        store, run, osv_root = (
            PurePosixPath(self.artifact_store_root),
            PurePosixPath(self.sandbox_artifact_root),
            PurePosixPath(self.osv_db_root),
        )
        for root in (store, run, osv_root):
            if not root.is_absolute() or root == root.parent or ".." in root.parts:
                raise ValueError(
                    "ARTIFACT_STORE_ROOT, SANDBOX_ARTIFACT_ROOT, and OSV_DB_ROOT "
                    "must be absolute paths below /"
                )
        for left, right in ((store, run), (store, osv_root), (run, osv_root)):
            if left == right or left in right.parents or right in left.parents:
                raise ValueError(
                    "ARTIFACT_STORE_ROOT, SANDBOX_ARTIFACT_ROOT, and OSV_DB_ROOT "
                    "must not contain each other"
                )
        return self

    @field_validator("sandbox_launcher_url")
    @classmethod
    def _require_plain_launcher_url(cls, value: SecretStr | None) -> SecretStr | None:
        # The same rule as `infra.sandbox.LauncherSandboxRunner`, checked at startup so a typo
        # stops the worker instead of failing the first scan. The message never repeats the
        # value, which may embed credentials.
        if value is None:
            return value
        message = "SANDBOX_LAUNCHER_URL must be http://host[:port] only"
        try:
            parts = urlsplit(value.get_secret_value())
            parts.port  # noqa: B018 - raises ValueError for a bad port; the value isn't needed
        except ValueError:
            raise ValueError(message) from None
        plain = (
            parts.scheme == "http"
            and parts.hostname
            and parts.username is None
            and parts.password is None
            and parts.path in ("", "/")
            and not parts.query
            and not parts.fragment
        )
        if not plain:
            raise ValueError(message)
        return value

    @model_validator(mode="after")
    def _validate_dns(self) -> Self:
        addresses = self.dns_resolver_addresses
        if not addresses:
            raise ValueError("DNS_RESOLVERS must list at least one resolver")
        for raw in addresses:
            try:
                address = ipaddress.ip_address(raw)
            except ValueError:
                raise ValueError("DNS_RESOLVERS must contain IP addresses") from None
            if is_blocked_address(address):
                raise ValueError("DNS_RESOLVERS must be public IP addresses")
        if self.dns_lifetime_seconds < self.dns_timeout_seconds:
            raise ValueError("DNS_LIFETIME_SECONDS must be at least DNS_TIMEOUT_SECONDS")
        return self

    @property
    def dns_resolver_addresses(self) -> tuple[str, ...]:
        return tuple(part.strip() for part in self.dns_resolvers.split(",") if part.strip())

    @property
    def app_encryption_key_bytes(self) -> bytes | None:
        """The decoded key, or None when unset. Unwrap only where a cipher is built."""
        key = self.app_encryption_key
        return None if key is None else _decode_app_key(key.get_secret_value())

    @property
    def app_encryption_old_key_bytes(self) -> tuple[bytes, ...]:
        """Previous app keys kept for rotation decryption; empty when unset."""
        keys = self.app_encryption_old_keys
        return () if keys is None else _parse_old_app_keys(keys.get_secret_value())

    @property
    def llm_allowed_base_host_set(self) -> frozenset[str]:
        """Normalized hostnames explicitly permitted as self-hosted org LLM base URLs."""
        return frozenset(
            normalized
            for part in self.llm_allowed_base_hosts.split(",")
            if (normalized := _normalize_allowed_host(part))
        )

    @property
    def secret_key_generated(self) -> bool:
        """True when no SECRET_KEY was given (dev/test only), so callers can warn about it."""
        return self._secret_key_generated

    @property
    def is_prod(self) -> bool:
        return self.env == "prod"

    @property
    def github_app_configured(self) -> bool:
        """True when GitHub App + OAuth credentials for installation verification are set."""
        return (
            self.github_app_id is not None
            and self.github_app_private_key is not None
            and self.github_app_client_id is not None
            and self.github_app_client_secret is not None
        )

    @property
    def github_app_private_key_pem(self) -> str | None:
        """Normalized PEM private key, or None when unset. Unwrap only when signing a JWT."""
        key = self.github_app_private_key
        return None if key is None else key.get_secret_value()

    @property
    def scanner_user_agent(self) -> str:
        """Identifying User-Agent for target HTTP requests (ADR 0033)."""
        try:
            version = importlib.metadata.version("attacksurf")
        except importlib.metadata.PackageNotFoundError:
            version = "0.1.0"
        contact = self.scanner_contact_url or self.app_base_url or DEFAULT_SCANNER_CONTACT_URL
        return f"attacksurf/{version} (+{contact})"


class _SandboxServiceSettings(BaseSettings):
    """Fields and checks shared by the sandbox services (ADR 0016), kept apart from app secrets.

    Environment only, no `.env`: services that drive Docker must not pick up a stray file.
    """

    # hide_input_in_errors: a bad value (e.g. a URL with a password) must not appear in startup
    # errors that land in logs.
    model_config = SettingsConfigDict(
        env_ignore_empty=True, extra="ignore", hide_input_in_errors=True
    )

    env: Literal["dev", "test", "prod"] = "dev"
    sandbox_artifact_root: str = "/var/lib/attacksurf/artifacts"
    sandbox_images_lock: str = "sandbox-images.lock"
    sandbox_allow_runc: bool = False  # dev/CI hosts without gVisor; refused in prod

    @model_validator(mode="after")
    def _validate_sandbox(self) -> Self:
        if self.env == "prod" and self.sandbox_allow_runc:
            raise ValueError("SANDBOX_ALLOW_RUNC (runc) is not allowed when ENV=prod")
        root = self.sandbox_artifact_root
        if not root.startswith("/") or root == "/" or ".." in root.split("/"):
            raise ValueError("the sandbox artifact root must be an absolute path below /")
        self.sandbox_artifact_root = root.rstrip("/")
        return self


class SandboxProxySettings(_SandboxServiceSettings):
    """`sandbox-proxy` only: the one process that holds the Docker socket."""

    sandbox_docker_socket: str = "/var/run/docker.sock"
    sandbox_proxy_host: str = "0.0.0.0"  # noqa: S104 - reachable only on an internal network
    sandbox_proxy_port: int = Field(default=8790, ge=1, le=65535)
    sandbox_proxy_state_path: str = "/var/lib/attacksurf/sandbox-proxy/state.json"

    @model_validator(mode="after")
    def _validate_state_path(self) -> Self:
        raw = self.sandbox_proxy_state_path
        if not raw.startswith("/") or raw == "/" or raw.endswith("/") or ".." in raw.split("/"):
            raise ValueError("the sandbox proxy state path must be an absolute file path below /")
        return self

    @property
    def allowed_runtimes(self) -> frozenset[str]:
        return frozenset({"runsc", "runc"} if self.sandbox_allow_runc else {"runsc"})


class SandboxLauncherSettings(_SandboxServiceSettings):
    """`sandbox-launcher` only: runs analyzers through the proxy, never touches Docker itself."""

    # May embed proxy credentials, so it is a secret; unwrap only where connecting.
    sandbox_proxy_url: SecretStr = SecretStr("http://sandbox-proxy:8790")
    sandbox_launcher_host: str = "0.0.0.0"  # noqa: S104 - reachable only on an internal network
    sandbox_launcher_port: int = Field(default=8791, ge=1, le=65535)
    sandbox_wall_time_seconds: int = Field(default=600, ge=1, le=SANDBOX_MAX_WALL_TIME_SECONDS)
    sandbox_max_concurrent_runs: int = Field(default=2, ge=1, le=16)
    # Test-only analyzers for the runtime tests and CI; refused in prod. Launcher only: the
    # proxy knows images by digest, never analyzer names.
    sandbox_fixture_analyzers: bool = False

    @model_validator(mode="after")
    def _refuse_fixture_analyzers_in_prod(self) -> Self:
        if self.env == "prod" and self.sandbox_fixture_analyzers:
            raise ValueError("SANDBOX_FIXTURE_ANALYZERS is not allowed when ENV=prod")
        return self

    @field_validator("sandbox_proxy_url")
    @classmethod
    def _require_http_proxy_url(cls, value: SecretStr) -> SecretStr:
        # Plain http only for now: the proxy is reached over an internal network. The message
        # never repeats the value, which may embed credentials.
        parts = urlsplit(value.get_secret_value())
        if parts.scheme != "http" or not parts.hostname:
            raise ValueError("SANDBOX_PROXY_URL must be an http:// URL with a host")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
