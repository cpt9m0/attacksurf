"""Production profiles must name registered plugins, carry the discovery cap, and select no
analysis scanner."""

from attacksurf.domain.scope import HttpPermission
from attacksurf.scanners.binary import android as _binary_android  # noqa: F401
from attacksurf.scanners.binary import android_sdks as _binary_android_sdks  # noqa: F401
from attacksurf.scanners.binary import ios as _binary_ios  # noqa: F401
from attacksurf.scanners.binary import native as _binary_native  # noqa: F401
from attacksurf.scanners.binary import secrets as _binary_secrets  # noqa: F401
from attacksurf.scanners.code import config as _code_config  # noqa: F401
from attacksurf.scanners.code import deps as _code_deps  # noqa: F401
from attacksurf.scanners.code import sast as _code_sast  # noqa: F401
from attacksurf.scanners.code import secrets as _code_secrets  # noqa: F401
from attacksurf.scanners.dns import axfr as _axfr  # noqa: F401
from attacksurf.scanners.dns import caa as _caa  # noqa: F401
from attacksurf.scanners.dns import discovery as _discovery  # noqa: F401
from attacksurf.scanners.dns import dnssec as _dnssec  # noqa: F401
from attacksurf.scanners.dns import email as _email  # noqa: F401
from attacksurf.scanners.dns import mx as _mx  # noqa: F401
from attacksurf.scanners.dns import ns as _ns  # noqa: F401
from attacksurf.scanners.dns import resolve as _resolve  # noqa: F401
from attacksurf.scanners.dns import takeover as _takeover  # noqa: F401
from attacksurf.scanners.dns import takeover_http as _takeover_http  # noqa: F401
from attacksurf.scanners.dns import whois as _whois  # noqa: F401
from attacksurf.scanners.profiles import (
    BINARY_STATIC_PROFILE,
    CODE_PROFILE,
    MAX_DISCOVERED_ASSETS,
    PROFILES,
    WORKER_PROFILES,
)
from attacksurf.scanners.registry import registry
from attacksurf.scanners.web import components as _web_components  # noqa: F401
from attacksurf.scanners.web import exposures as _web_exposures  # noqa: F401
from attacksurf.scanners.web import headers as _web_headers  # noqa: F401
from attacksurf.scanners.web import probe as _web_probe  # noqa: F401
from attacksurf.scanners.web import tls as _web_tls  # noqa: F401
from attacksurf.scanners.web import wordpress as _web_wordpress  # noqa: F401


def test_dns_passive_profile_is_valid_and_selects_the_ct_discovery_scanner() -> None:
    profile = PROFILES["dns_passive"]

    registry.validate(profile)

    assert profile.discover == ("dns.discovery.ct",)
    assert profile.checks == (
        "dns.resolve",
        "dns.email",
        "dns.takeover",
        "dns.takeover.http",
        "dns.dnssec",
        "dns.ns",
        "dns.mx",
        "dns.caa",
        "dns.whois",
        "dns.axfr",
    )
    assert profile.max_discovered_assets == MAX_DISCOVERED_ASSETS
    scanner = registry.get(profile.discover[0])
    assert scanner.queue == "passive"
    assert not scanner.requires_verification


def test_web_active_profile_is_valid_and_selects_active_web_probe() -> None:
    profile = PROFILES["web_active"]

    registry.validate(profile)

    assert profile.discover == ("web.probe",)
    assert profile.checks == (
        "web.components",
        "web.tls",
        "web.headers",
        "web.cors",
        "web.exposures",
        "web.wordpress",
    )
    assert profile.max_discovered_assets == MAX_DISCOVERED_ASSETS
    scanner = registry.get(profile.discover[0])
    assert scanner.queue == "active"
    assert scanner.requires_verification is True
    comp_scanner = registry.get("web.components")
    assert comp_scanner.queue == "passive"
    assert comp_scanner.grant.http is HttpPermission.NONE
    tls_scanner = registry.get("web.tls")
    assert tls_scanner.queue == "active"
    assert tls_scanner.requires_verification is True
    assert tls_scanner.grant.tls is True
    headers_scanner = registry.get("web.headers")
    assert headers_scanner.queue == "passive"
    assert headers_scanner.grant.http is HttpPermission.NONE
    cors_scanner = registry.get("web.cors")
    assert cors_scanner.queue == "active"
    assert cors_scanner.requires_verification is True
    assert cors_scanner.grant.http is HttpPermission.TARGET
    exp_scanner = registry.get("web.exposures")
    assert exp_scanner.queue == "active"
    assert exp_scanner.requires_verification is True
    assert exp_scanner.grant.http is HttpPermission.TARGET
    assert exp_scanner.grant.http_methods == frozenset({"GET", "HEAD"})
    assert exp_scanner.grant.soft_404_probe is True
    assert exp_scanner.grant.follow_redirects is False
    wp_scanner = registry.get("web.wordpress")
    assert wp_scanner.queue == "active"
    assert wp_scanner.requires_verification is True
    assert wp_scanner.grant.http is HttpPermission.TARGET
    assert wp_scanner.grant.http_methods == frozenset({"GET"})
    assert wp_scanner.grant.soft_404_probe is True
    assert wp_scanner.grant.follow_redirects is False


def test_scheduled_profile_is_dns_only_and_not_public() -> None:
    profile = WORKER_PROFILES["dns_scheduled"]

    registry.validate(profile)
    assert "dns_scheduled" not in PROFILES
    assert not profile.discover
    assert profile.checks == ("dns.resolve", "dns.email", "dns.dnssec")
    # `dns.resolve` still emits new IP/CNAME assets: keep the same admission cap as `dns_passive`.
    assert profile.max_discovered_assets == MAX_DISCOVERED_ASSETS
    for name in profile.checks:
        scanner = registry.get(name)
        assert scanner.queue == "passive"
        assert scanner.grant.http is HttpPermission.NONE
        assert not scanner.grant.zone_transfer
        assert not scanner.grant.sandbox_analyzers
        assert not scanner.grant.rdap


def test_binary_static_profile_is_analysis_only_and_not_public() -> None:
    profile = WORKER_PROFILES[BINARY_STATIC_PROFILE]

    registry.validate(profile)
    assert BINARY_STATIC_PROFILE not in PROFILES
    assert not profile.discover
    assert profile.checks == (
        "binary.native",
        "binary.secrets",
        "binary.android",
        "binary.android.sdks",
        "binary.ios",
    )
    scanner = registry.get("binary.native")
    assert scanner.queue == "analysis"
    assert scanner.grant.http is HttpPermission.NONE
    assert scanner.grant.dns_lookups == 0
    assert scanner.grant.sandbox_analyzers == frozenset({"binary-native"})
    secrets_scanner = registry.get("binary.secrets")
    assert secrets_scanner.queue == "analysis"
    assert secrets_scanner.grant.http is HttpPermission.NONE
    assert secrets_scanner.grant.dns_lookups == 0
    assert secrets_scanner.grant.sandbox_analyzers == frozenset({"binary-secrets"})
    android_scanner = registry.get("binary.android")
    assert android_scanner.queue == "analysis"
    assert android_scanner.grant.http is HttpPermission.NONE
    assert android_scanner.grant.dns_lookups == 0
    assert android_scanner.grant.sandbox_analyzers == frozenset({"binary-android"})
    sdks_scanner = registry.get("binary.android.sdks")
    assert sdks_scanner.queue == "analysis"
    assert sdks_scanner.grant.http is HttpPermission.NONE
    assert sdks_scanner.grant.dns_lookups == 0
    assert sdks_scanner.grant.sandbox_analyzers == frozenset({"binary-android-sdks"})
    ios_scanner = registry.get("binary.ios")
    assert ios_scanner.queue == "analysis"
    assert ios_scanner.grant.http is HttpPermission.NONE
    assert ios_scanner.grant.dns_lookups == 0
    assert ios_scanner.grant.sandbox_analyzers == frozenset({"binary-ios"})


def test_code_profile_is_analysis_only_and_not_public() -> None:
    profile = WORKER_PROFILES[CODE_PROFILE]

    registry.validate(profile)
    assert CODE_PROFILE not in PROFILES
    assert not profile.discover
    assert profile.checks == ("code.secrets", "code.config", "code.deps", "code.sast")
    secrets_scanner = registry.get("code.secrets")
    assert secrets_scanner.queue == "analysis"
    assert secrets_scanner.grant.http is HttpPermission.NONE
    assert secrets_scanner.grant.dns_lookups == 0
    assert secrets_scanner.grant.sandbox_analyzers == frozenset({"gitleaks"})
    config_scanner = registry.get("code.config")
    assert config_scanner.queue == "analysis"
    assert config_scanner.grant.http is HttpPermission.NONE
    assert config_scanner.grant.dns_lookups == 0
    assert config_scanner.grant.sandbox_analyzers == frozenset({"trivy"})
    deps_scanner = registry.get("code.deps")
    assert deps_scanner.queue == "analysis"
    assert deps_scanner.grant.http is HttpPermission.NONE
    assert deps_scanner.grant.dns_lookups == 0
    assert deps_scanner.grant.sandbox_analyzers == frozenset({"osv-scanner"})
    sast_scanner = registry.get("code.sast")
    assert sast_scanner.queue == "analysis"
    assert sast_scanner.grant.http is HttpPermission.NONE
    assert sast_scanner.grant.dns_lookups == 0
    assert sast_scanner.grant.sandbox_analyzers == frozenset({"opengrep"})


def test_only_analysis_worker_profiles_select_analysis_scanners() -> None:
    analysis_profiles = {BINARY_STATIC_PROFILE, CODE_PROFILE}
    for name, profile in WORKER_PROFILES.items():
        scanners = [registry.get(check) for check in profile.discover + profile.checks]
        if name in analysis_profiles:
            assert all(s.queue == "analysis" and s.grant.sandbox_analyzers for s in scanners)
        else:
            assert all(s.queue != "analysis" and not s.grant.sandbox_analyzers for s in scanners)


def test_no_profile_selects_an_analysis_scanner() -> None:
    for profile in PROFILES.values():
        for name in profile.discover + profile.checks:
            scanner = registry.get(name)

            needs_analyzer = scanner.queue == "analysis" or bool(scanner.grant.sandbox_analyzers)

            assert not needs_analyzer, (
                f"profile {profile.name!r} selects {name!r}, which needs a sandbox analyzer; "
                "no profile may until the first analyzer ships (ADR 0031 / #92)"
            )
