"""Per-process worker state: settings, the database session factory and the scanner gate."""

from functools import lru_cache
from pathlib import Path

import redis
from sqlalchemy.orm import Session, sessionmaker

from attacksurf.config import Settings, get_settings
from attacksurf.domain.artifacts import ArtifactPolicy, ArtifactStore
from attacksurf.domain.cache import ScanCache
from attacksurf.domain.git_fetch import RepoFetcher, RepoFetchGate
from attacksurf.domain.net import IpIntel, TargetRateLimiter, TxtLookup
from attacksurf.domain.notifications import EmailSender
from attacksurf.domain.sandbox import SandboxRunner, UnconfiguredSandboxRunner
from attacksurf.domain.scanners import ScannerGate
from attacksurf.domain.secrets import SecretHasher, UnconfiguredSecretHasher
from attacksurf.infra.authoritative_dns import AuthoritativeTxtLookup
from attacksurf.infra.cache import RedisScanCache
from attacksurf.infra.crypto import EnvelopeCipher, HmacSecretHasher
from attacksurf.infra.db.session import create_db_engine, create_session_factory
from attacksurf.infra.dns import DnsPythonResolver
from attacksurf.infra.email import SmtpEmailSender
from attacksurf.infra.git_fetcher import DulwichGitFetcher
from attacksurf.infra.http import SafeHttpClient
from attacksurf.infra.ip_intel import Ip2AsnLookup
from attacksurf.infra.osv import OsvHttpDownloader, build_osv_downloader
from attacksurf.infra.rate_limit import RedisTargetRateLimiter, TargetRateLimitPolicy
from attacksurf.infra.sandbox import LauncherSandboxRunner
from attacksurf.infra.scope_guard import ScopeGuard
from attacksurf.infra.storage import LocalArtifactStore
from attacksurf.infra.vulnintel import build_vulnintel_http_client
from attacksurf.services.ownership import DbOwnershipChecker
from attacksurf.services.vulnintel import DbVulnIntelLookup

# crt.sh regularly takes several seconds; the client's 5 s default is too tight for it.
SCANNER_HTTP_TIMEOUT_SECONDS = 15.0
REDIS_SOCKET_TIMEOUT_SECONDS = 1.0


def settings() -> Settings:
    return get_settings()


@lru_cache(maxsize=1)
def session_factory() -> sessionmaker[Session]:
    """Created on first use in each worker process, never shared across a fork."""
    return create_session_factory(create_db_engine(settings()))


@lru_cache(maxsize=1)
def dns_resolver() -> DnsPythonResolver:
    current = settings()
    return DnsPythonResolver(
        nameservers=current.dns_resolver_addresses,
        timeout=current.dns_timeout_seconds,
        lifetime=current.dns_lifetime_seconds,
        max_concurrency=current.dns_max_concurrency,
    )


@lru_cache(maxsize=1)
def txt_lookup() -> TxtLookup:
    """Ownership checks: needs the A/AAAA/NS answers, so it takes the dnspython resolver."""
    return AuthoritativeTxtLookup(dns_resolver())


@lru_cache(maxsize=1)
def ip_intel() -> IpIntel:
    """Offline ASN/org enrichment; an unset path means lookups return None."""
    return Ip2AsnLookup(settings().ip_asn_db_path)


@lru_cache(maxsize=1)
def scan_cache() -> ScanCache:
    """Public source-data cache; created after fork and shared by this process's runs.

    Redis errors are converted to misses by the adapter, so sending a scan through it never
    turns a cache outage into a job failure.
    """
    return RedisScanCache(
        redis.Redis.from_url(
            settings().redis_url.get_secret_value(),
            decode_responses=True,
            socket_connect_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
            socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
        )
    )


@lru_cache(maxsize=1)
def artifact_store() -> ArtifactStore:
    """Encrypted artifact storage (ADR 0028). Without `APP_ENCRYPTION_KEY` it only deletes."""
    current = settings()
    key = current.app_encryption_key_bytes
    return LocalArtifactStore(
        Path(current.artifact_store_root),
        Path(current.sandbox_artifact_root),
        EnvelopeCipher(key, purpose=b"artifact") if key else None,
    )


@lru_cache(maxsize=1)
def artifact_policy() -> ArtifactPolicy:
    current = settings()
    return ArtifactPolicy(
        max_bytes=current.artifact_max_bytes,
        org_quota_bytes=current.artifact_org_quota_bytes,
        retention_hours=current.artifact_retention_hours,
    )


@lru_cache(maxsize=1)
def sandbox_runner() -> SandboxRunner:
    """Off unless SANDBOX_LAUNCHER_URL is set; one client and pool per process."""
    url = settings().sandbox_launcher_url
    if url is None:
        return UnconfiguredSandboxRunner()
    return LauncherSandboxRunner(url.get_secret_value())


@lru_cache(maxsize=1)
def target_rate_limiter() -> TargetRateLimiter:
    """Per-(org, host) active-target limiter; created after fork and shared per worker process."""
    current = settings()
    return RedisTargetRateLimiter(
        redis.Redis.from_url(
            current.redis_url.get_secret_value(),
            decode_responses=True,
            socket_connect_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
            socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
        ),
        TargetRateLimitPolicy(
            rps=current.active_target_rate_limit_rps,
            burst=current.active_target_rate_limit_burst,
            max_concurrency=current.active_target_max_concurrency,
        ),
    )


@lru_cache(maxsize=1)
def secret_hasher() -> SecretHasher:
    """Per-org keyed HMAC secret hasher (ADR 0035). Fails closed without `APP_ENCRYPTION_KEY`."""
    key = settings().app_encryption_key_bytes
    if key is None:
        return UnconfiguredSecretHasher()
    return HmacSecretHasher(key)


def scanner_gate() -> ScannerGate:
    """The production gate: active checks run only on assets whose root proved ownership (#14)."""
    current = settings()
    return ScopeGuard(
        dns=dns_resolver(),
        http=http_client(),
        ownership=DbOwnershipChecker(session_factory()),
        cache=scan_cache(),
        ip_intel=ip_intel(),
        sandbox=sandbox_runner(),
        active_scans_enabled=current.active_scans_enabled,
        rate_limiter=target_rate_limiter(),
        user_agent=current.scanner_user_agent,
        vuln_intel=DbVulnIntelLookup(session_factory()),
        secret_hasher=secret_hasher(),
    )


@lru_cache(maxsize=1)
def email_sender() -> EmailSender | None:
    """Outbound SMTP sender (#28); None when SMTP_HOST is unset."""
    current = settings()
    if current.smtp_host is None:
        return None
    return SmtpEmailSender(
        host=current.smtp_host,
        port=current.smtp_port,
        from_addr=current.smtp_from,
        tls=current.smtp_tls,
        user=current.smtp_user,
        password=current.smtp_password,
        timeout_seconds=current.smtp_timeout_seconds,
    )


def http_client() -> SafeHttpClient:
    """Base client: refuses every redirect on its own; runs get an allowlisted copy."""
    return SafeHttpClient(dns_resolver(), timeout_seconds=SCANNER_HTTP_TIMEOUT_SECONDS)


def vulnintel_http_client() -> SafeHttpClient:
    """Run-scoped client allowlisted only to NVD, CISA KEV, and FIRST EPSS HTTPS endpoints."""
    return build_vulnintel_http_client(dns_resolver(), user_agent=settings().scanner_user_agent)


def osv_http_client() -> OsvHttpDownloader:
    """Run-scoped streaming downloader allowlisted only to the OSV public bucket host."""
    return build_osv_downloader(dns_resolver(), user_agent=settings().scanner_user_agent)


def repo_fetch_gate() -> RepoFetchGate:
    """ScopeGuard for `worker-fetch`: internet egress to allowlisted forges, never the sandbox."""
    current = settings()
    return ScopeGuard(
        dns=dns_resolver(),
        http=http_client(),
        ownership=DbOwnershipChecker(session_factory()),
        sandbox=UnconfiguredSandboxRunner(),
        user_agent=current.scanner_user_agent,
    )


def repo_fetcher() -> RepoFetcher:
    """Dulwich smart-HTTP fetcher bounded by `ARTIFACT_MAX_BYTES` (ADR 0017)."""
    return DulwichGitFetcher(max_body_bytes=settings().artifact_max_bytes)
