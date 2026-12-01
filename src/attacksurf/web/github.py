"""Shared GitHub App client factory for web routes (patchable in tests)."""

from attacksurf.domain.github_app import GitHubAppClient
from attacksurf.infra.dns import DnsPythonResolver
from attacksurf.infra.github_app import build_github_app_client
from attacksurf.web.auth import get_settings


def get_github_app_client() -> GitHubAppClient:
    """Build a ScopeGuard-pinned `GitHubAppClient` from application settings."""
    settings = get_settings()
    resolver = DnsPythonResolver(
        nameservers=settings.dns_resolver_addresses,
        timeout=settings.dns_timeout_seconds,
        lifetime=settings.dns_lifetime_seconds,
        max_concurrency=settings.dns_max_concurrency,
    )
    return build_github_app_client(settings, resolver)
