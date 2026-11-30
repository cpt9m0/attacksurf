import pytest

from attacksurf.domain.assets import AssetType
from attacksurf.domain.scanners import (
    AssetRef,
    ScanContext,
    ScannerGrant,
    ScanOutput,
    ScanProfile,
)
from attacksurf.domain.scope import HttpPermission
from attacksurf.scanners.registry import ScannerRegistry


class EmptyScanner:
    name = "test.empty"
    asset_types = frozenset({AssetType.DOMAIN})
    queue = "passive"
    requires_verification = False
    timeout_seconds = 1.0
    grant = ScannerGrant()

    def run(self, ctx: ScanContext, asset: AssetRef) -> ScanOutput:
        return ScanOutput()


def test_registration_rejects_duplicate_names() -> None:
    registry = ScannerRegistry()
    assert registry.register(EmptyScanner) is EmptyScanner
    with pytest.raises(ValueError, match="duplicate"):
        registry.register(EmptyScanner)


def test_profile_rejects_unknown_plugins() -> None:
    with pytest.raises(ValueError, match="unknown scanner"):
        ScannerRegistry().validate(ScanProfile(name="test", discover=("missing",)))


def test_registration_rejects_invalid_timeout() -> None:
    class BadScanner(EmptyScanner):
        timeout_seconds = 0.0

    with pytest.raises(ValueError, match="timeout"):
        ScannerRegistry().register(BadScanner)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("name", "invalid name"),
        ("queue", "unknown"),
        ("asset_types", frozenset()),
        ("timeout_seconds", float("nan")),
    ],
)
def test_registry_rejects_invalid_metadata(field: str, value: object) -> None:
    class Invalid(EmptyScanner):
        pass

    setattr(Invalid, field, value)
    with pytest.raises(ValueError, match=r"invalid|asset types|timeout"):
        ScannerRegistry().register(Invalid)


def test_registration_rejects_target_http_without_verification() -> None:
    """Target HTTP is an active check: the plugin must declare that it needs ownership proof."""

    class UnverifiedTarget(EmptyScanner):
        name = "test.unverified_target"
        requires_verification = False
        grant = ScannerGrant(http=HttpPermission.TARGET, dns_lookups=1)

    with pytest.raises(ValueError, match="requires_verification"):
        ScannerRegistry().register(UnverifiedTarget)


def test_registration_accepts_target_http_when_verification_and_active_queue_are_declared() -> None:
    class VerifiedTarget(EmptyScanner):
        name = "test.verified_target"
        queue = "active"
        requires_verification = True
        grant = ScannerGrant(http=HttpPermission.TARGET, dns_lookups=1)

    assert ScannerRegistry().register(VerifiedTarget) is VerifiedTarget


def test_registration_rejects_target_http_on_passive_queue() -> None:
    class PassiveTarget(EmptyScanner):
        name = "test.passive_target"
        queue = "passive"
        requires_verification = True
        grant = ScannerGrant(http=HttpPermission.TARGET, dns_lookups=1)

    with pytest.raises(ValueError, match="active queue"):
        ScannerRegistry().register(PassiveTarget)


def test_profiles_reject_duplicate_scanners_and_unconsumed_queues() -> None:
    registry = ScannerRegistry()
    registry.register(EmptyScanner)
    with pytest.raises(ValueError, match="duplicate"):
        registry.validate(ScanProfile("test", checks=(EmptyScanner.name, EmptyScanner.name)))

    class ActiveScanner(EmptyScanner):
        name = "test.active"
        queue = "active"
        requires_verification = True

    registry.register(ActiveScanner)
    registry.validate(ScanProfile("test", checks=(ActiveScanner.name,)))

    class AnalysisScanner(EmptyScanner):
        name = "test.analysis"
        queue = "analysis"

    registry.register(AnalysisScanner)
    registry.validate(ScanProfile("test", checks=(AnalysisScanner.name,)))
    with pytest.raises(ValueError, match="discover stage"):
        registry.validate(ScanProfile("test", discover=(AnalysisScanner.name,)))
    with pytest.raises(ValueError, match="mix network and analysis"):
        registry.validate(ScanProfile("test", checks=(EmptyScanner.name, AnalysisScanner.name)))

    class NetworkAnalysisScanner(EmptyScanner):
        name = "test.network_analysis"
        queue = "analysis"
        grant = ScannerGrant(dns_lookups=1)

    with pytest.raises(ValueError, match="network grants"):
        registry.register(NetworkAnalysisScanner)

    with pytest.raises(ValueError, match="max_discovered_assets"):
        registry.validate(ScanProfile("test", checks=(EmptyScanner.name,), max_discovered_assets=0))


@pytest.mark.parametrize(
    ("http", "hosts", "lookups", "error"),
    [
        (HttpPermission.SERVICES, frozenset(), 0, "at least one http host"),
        (HttpPermission.NONE, frozenset({"crt.sh"}), 0, "only meaningful for services"),
        (HttpPermission.NONE, frozenset(), -1, "negative dns budget"),
        (HttpPermission.SERVICES, frozenset({"not a host"}), 1, "invalid http host"),
        (HttpPermission.SERVICES, frozenset({"localhost"}), 1, "invalid http host"),
    ],
)
def test_grants_are_validated_at_registration(
    http: HttpPermission, hosts: frozenset[str], lookups: int, error: str
) -> None:
    class BadGrant(EmptyScanner):
        name = "test.bad_grant"

    with pytest.raises(ValueError, match=error):
        ScannerGrant(http=http, http_hosts=hosts, dns_lookups=lookups)
    # The dataclass is frozen, so a plugin can't patch a bad grant in after construction either.
    with pytest.raises(ValueError, match=error):
        BadGrant.grant = ScannerGrant(http=http, http_hosts=hosts, dns_lookups=lookups)


def test_registration_rejects_zone_transfer_without_verification() -> None:
    """A zone transfer asks a live nameserver for its zone: it is an active check."""

    class UnverifiedTransfer(EmptyScanner):
        name = "test.unverified_transfer"
        requires_verification = False
        grant = ScannerGrant(zone_transfer=True, dns_lookups=3)

    with pytest.raises(ValueError, match="requires_verification"):
        ScannerRegistry().register(UnverifiedTransfer)


def test_registration_accepts_zone_transfer_when_verification_and_active_queue_are_declared() -> (
    None
):
    class VerifiedTransfer(EmptyScanner):
        name = "test.verified_transfer"
        queue = "active"
        requires_verification = True
        grant = ScannerGrant(zone_transfer=True, dns_lookups=3)

    assert ScannerRegistry().register(VerifiedTransfer) is VerifiedTransfer


def test_registration_rejects_zone_transfer_on_passive_queue() -> None:
    class PassiveTransfer(EmptyScanner):
        name = "test.passive_transfer"
        queue = "passive"
        requires_verification = True
        grant = ScannerGrant(zone_transfer=True, dns_lookups=3)

    with pytest.raises(ValueError, match="active queue"):
        ScannerRegistry().register(PassiveTransfer)


def test_registration_and_grant_validation_for_tls() -> None:
    with pytest.raises(ValueError, match="only meaningful when tls is enabled"):
        ScannerGrant(tls=False, tls_ports=frozenset({443, 8443}))
    with pytest.raises(ValueError, match="at least one port"):
        ScannerGrant(tls=True, tls_ports=frozenset())
    with pytest.raises(ValueError, match="allowed web ports"):
        ScannerGrant(tls=True, tls_ports=frozenset({22}))

    class UnverifiedTls(EmptyScanner):
        name = "test.unverified_tls"
        queue = "active"
        requires_verification = False
        grant = ScannerGrant(tls=True, dns_lookups=1)

    with pytest.raises(ValueError, match="requires_verification"):
        ScannerRegistry().register(UnverifiedTls)

    class PassiveTls(EmptyScanner):
        name = "test.passive_tls"
        queue = "passive"
        requires_verification = True
        grant = ScannerGrant(tls=True, dns_lookups=1)

    with pytest.raises(ValueError, match="active queue"):
        ScannerRegistry().register(PassiveTls)

    class ValidTls(EmptyScanner):
        name = "test.valid_tls"
        queue = "active"
        requires_verification = True
        grant = ScannerGrant(tls=True, tls_ports=frozenset({443, 8443}), dns_lookups=1)

    assert ScannerRegistry().register(ValidTls) is ValidTls
