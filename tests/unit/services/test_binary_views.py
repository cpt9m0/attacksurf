"""Unit tests for pure helpers in `services.binary_views` (#108)."""

from attacksurf.domain.rules.binary import BINARY_RULES
from attacksurf.services.binary_views import (
    BinaryFindingCategory,
    _arch_summary,
    _build_android_panel,
    _build_hardening_matrix,
    _build_hashes,
    _build_ios_panel,
    _build_signing_summary,
    _display_name,
    _format_evidence_lines,
    _format_info,
    _version_label,
    binary_finding_category,
)


def test_every_catalog_binary_rule_maps_to_expected_category() -> None:
    for rule in BINARY_RULES:
        category = binary_finding_category(rule.id)
        if rule.id.startswith("binary.secrets."):
            assert category is BinaryFindingCategory.SECRETS
        elif (
            rule.id.startswith("binary.components.")
            or rule.id == "binary.android.vulnerable_library"
        ):
            assert category is BinaryFindingCategory.COMPONENTS
        elif rule.id.startswith(("binary.android.", "binary.ios.")):
            assert category is BinaryFindingCategory.MOBILE
        elif rule.id.startswith("binary.hardening."):
            assert category is BinaryFindingCategory.HARDENING
        elif rule.id.startswith(("binary.network.", "binary.references.")):
            assert category is BinaryFindingCategory.NETWORK
        else:
            raise AssertionError(f"Unmapped binary rule: {rule.id}")


def test_unknown_binary_rule_falls_back_to_other() -> None:
    assert binary_finding_category("binary.future.check") is BinaryFindingCategory.OTHER
    assert binary_finding_category("dns.email.dmarc_missing") is BinaryFindingCategory.OTHER


def test_format_name_version_and_arch_derivation() -> None:
    sha = "a" * 64
    apk_details = {
        "upload": {"filename": "acme.apk", "format_hint": "zip"},
        "binary": {
            "format": "apk",
            "slices": [
                {"abi": "arm64-v8a", "arch": "arm64", "bitness": 64},
                {"abi": "armeabi-v7a", "arch": "arm", "bitness": 32},
            ],
        },
        "android": {"package": "com.acme.pay", "version_name": "2.4.0", "version_code": "204"},
    }
    assert _format_info(apk_details) == ("apk", "Android APK")
    assert _display_name(apk_details, "acme.apk", "com.acme.pay", sha[:12]) == "com.acme.pay"
    assert _version_label(apk_details) == "2.4.0 (204)"
    assert _arch_summary(apk_details, "apk") == "arm64-v8a, armeabi-v7a"

    ios_details = {
        "binary": {"format": "ipa", "slices": []},
        "ios": {
            "display_name": "Acme Wallet",
            "bundle_id": "com.acme.wallet",
            "short_version": "3.1.0",
            "version": "99",
        },
    }
    assert _format_info(ios_details) == ("ipa", "iOS IPA")
    assert _display_name(ios_details, "wallet.ipa", "com.acme.wallet", sha[:12]) == "Acme Wallet"
    assert _version_label(ios_details) == "3.1.0 (99)"
    assert _arch_summary(ios_details, "ipa") == "No Mach-O slices"

    elf_details = {
        "upload": {"filename": "libssl.so", "format_hint": "elf"},
        "binary": {
            "format": "elf",
            "slices": [{"arch": "x86_64", "bitness": 64, "soname": "libssl.so.3"}],
        },
    }
    assert _version_label(elf_details) == "libssl.so.3"
    assert _arch_summary(elf_details, "elf") == "x86_64 (64-bit)"

    assert _format_info({"upload": {"format_hint": "zip"}}) == ("zip", "Mobile archive (ZIP)")
    assert _format_info({}) == (None, "Unknown")


def test_build_hashes_validates_lengths_and_falls_back_to_asset_value() -> None:
    sha256 = "1" * 64
    sha1 = "2" * 40
    md5 = "3" * 32
    hashes = _build_hashes(
        f"sha256:{sha256}", {"hashes": {"sha256": sha256, "sha1": sha1, "md5": md5}}
    )
    assert hashes.sha256 == sha256
    assert hashes.sha1 == sha1
    assert hashes.md5 == md5

    invalid = _build_hashes(
        f"sha256:{sha256}", {"hashes": {"sha256": "nope", "sha1": "bad", "md5": 123}}
    )
    assert invalid.sha256 == sha256
    assert invalid.sha1 is None
    assert invalid.md5 is None


def test_hardening_matrix_for_elf_pe_macho_and_ipa() -> None:
    elf = _build_hardening_matrix(
        {
            "binary": {
                "format": "elf",
                "slices": [
                    {
                        "index": 0,
                        "format": "elf",
                        "arch": "x86_64",
                        "bitness": 64,
                        "file_type": "executable",
                        "stripped": True,
                        "libraries": ["libc.so.6"],
                        "hardening": {
                            "pie": True,
                            "nx": True,
                            "relro": "partial",
                            "stack_canary": False,
                            "fortify": True,
                            "unsafe_rpath": ["/tmp/lib"],  # noqa: S108
                        },
                    }
                ],
            }
        }
    )
    assert [col for col, _ in elf.columns] == [
        "pie",
        "nx",
        "relro",
        "stack_canary",
        "fortify",
        "rpath",
    ]
    assert [(c.key, c.state, c.value) for c in elf.rows[0].cells] == [
        ("pie", "pass", "Pass"),
        ("nx", "pass", "Pass"),
        ("relro", "partial", "Partial"),
        ("stack_canary", "fail", "Missing"),
        ("fortify", "pass", "Pass"),
        ("rpath", "fail", "Unsafe (1)"),
    ]

    pe = _build_hardening_matrix(
        {
            "binary": {
                "format": "pe",
                "slices": [
                    {
                        "index": 0,
                        "format": "pe",
                        "arch": "x86",
                        "bitness": 32,
                        "file_type": "executable",
                        "stripped": False,
                        "libraries": [],
                        "hardening": {
                            "dynamic_base": True,
                            "high_entropy_va": False,
                            "nx_compat": False,
                            "cfg": True,
                            "signed": False,
                        },
                    }
                ],
            }
        }
    )
    assert [(c.key, c.state) for c in pe.rows[0].cells] == [
        ("dynamic_base", "pass"),
        ("high_entropy_va", "na"),
        ("nx_compat", "fail"),
        ("cfg", "pass"),
        ("signed", "fail"),
    ]

    macho_fat = _build_hardening_matrix(
        {
            "binary": {
                "format": "macho_fat",
                "slices": [
                    {
                        "index": 0,
                        "format": "macho",
                        "arch": "arm64",
                        "bitness": 64,
                        "file_type": "executable",
                        "stripped": False,
                        "libraries": [],
                        "hardening": {
                            "pie": True,
                            "signed": True,
                            "hardened_runtime": False,
                            "get_task_allow": True,
                        },
                    }
                ],
            }
        }
    )
    assert macho_fat.rows[0].target_label == "Slice 0"
    assert [(c.key, c.state, c.value) for c in macho_fat.rows[0].cells] == [
        ("pie", "pass", "Pass"),
        ("signed", "pass", "Pass"),
        ("hardened_runtime", "fail", "Missing"),
        ("get_task_allow", "fail", "Enabled"),
    ]

    ipa = _build_hardening_matrix(
        {
            "binary": {
                "format": "ipa",
                "slices": [
                    {
                        "index": 0,
                        "format": "macho",
                        "arch": "arm64",
                        "bitness": 64,
                        "file_type": "executable",
                        "path": "Payload/App.app/App",
                        "stripped": True,
                        "libraries": [],
                        "hardening": {"pie": True, "signed": True, "crypt_id": 1},
                    }
                ],
            }
        }
    )
    assert [col for col, _ in ipa.columns] == ["pie", "signed", "crypt_id"]
    assert [(c.key, c.state, c.value) for c in ipa.rows[0].cells] == [
        ("pie", "pass", "Pass"),
        ("signed", "pass", "Pass"),
        ("crypt_id", "info", "Encrypted (1)"),
    ]


def test_signing_android_ios_and_evidence_formatting() -> None:
    signing = _build_signing_summary(
        {
            "android": {
                "signing": {
                    "signed": True,
                    "schemes": ["v1"],
                    "certificates": [
                        {
                            "sha256": "a" * 64,
                            "subject": "CN=Android Debug",
                            "issuer": "CN=Android Debug",
                            "is_debug": True,
                            "self_signed": True,
                        }
                    ],
                }
            }
        }
    )
    assert signing.has_debug_cert is True
    assert signing.status_label == "Signed (debug / test key)"
    assert signing.schemes == ("v1",)

    android = _build_android_panel(
        {
            "android": {
                "package": "com.acme.app",
                "permissions": ["android.permission.INTERNET", "android.permission.CAMERA"],
                "dangerous_permissions": ["android.permission.CAMERA"],
                "exported_components": [
                    {"kind": "activity", "name": ".Main", "protected": False, "is_launcher": True},
                    {"kind": "provider", "name": ".Data", "protected": False, "is_launcher": False},
                ],
                "deep_links": [
                    {"component": ".Main", "scheme": "https", "host": "app.acme.example"}
                ],
            }
        }
    )
    assert android is not None
    assert android.normal_permissions == ("android.permission.INTERNET",)
    assert android.dangerous_permissions == ("android.permission.CAMERA",)
    assert [c.status for c in android.exported_components] == ["launcher", "unprotected"]

    ios = _build_ios_panel(
        {
            "ios": {
                "bundle_id": "com.acme.ios",
                "min_os_version": "9.0",
                "ats": {
                    "present": True,
                    "allows_arbitrary_loads": True,
                    "allows_local_networking": True,
                    "exception_domains": [],
                },
                "encryption": {"any_encrypted": True, "encrypted_binaries": []},
            }
        }
    )
    assert ios is not None
    assert ios.ats is not None
    assert ios.ats.has_ios10_override is True
    assert ios.ats.pre_ios10_vulnerable is True

    secret_lines, _ = _format_evidence_lines(
        "binary.secrets.aws_access_key",
        {"preview": "AKIA***", "occurrences": [{"source": "res/strings.xml", "encoding": "utf-8"}]},
    )
    assert secret_lines == ("Preview: AKIA***", "res/strings.xml (utf-8)")

    cve_lines, cve_truncated = _format_evidence_lines(
        "binary.components.known_vulnerable",
        {
            "product": "OpenSSL",
            "version": "1.1.1k",
            "total_cves": 1,
            "kev_count": 1,
            "cves": [{"cve_id": "CVE-2023-0286", "cvss": 7.4, "in_kev": True}],
        },
    )
    assert cve_lines == ("OpenSSL 1.1.1k · 1 CVE · 1 in CISA KEV", "CVE-2023-0286 (CVSS 7.4) [KEV]")
    assert cve_truncated is False

    many_cves, many_cves_truncated = _format_evidence_lines(
        "binary.components.known_vulnerable",
        {
            "product": "OpenSSL",
            "version": "1.1.1k",
            "total_cves": 22,
            "kev_count": 0,
            "cves_truncated": False,
            "cves": [{"cve_id": f"CVE-2023-{i:04d}", "cvss": 5.0} for i in range(22)],
        },
    )
    assert len(many_cves) == 21
    assert many_cves_truncated is True

    adv_lines, adv_truncated = _format_evidence_lines(
        "binary.android.vulnerable_library",
        {
            "package": "com.squareup.okhttp3:okhttp",
            "version": "3.12.0",
            "total_advisories": 1,
            "kev_count": 0,
            "advisories": [{"id": "GHSA-xxxx", "cvss": 5.3, "in_kev": False}],
        },
    )
    assert adv_lines == ("com.squareup.okhttp3:okhttp 3.12.0 · 1 advisory", "GHSA-xxxx (CVSS 5.3)")
    assert adv_truncated is False

    many_adv, many_adv_truncated = _format_evidence_lines(
        "binary.android.vulnerable_library",
        {
            "package": "com.squareup.okhttp3:okhttp",
            "version": "3.12.0",
            "total_advisories": 23,
            "kev_count": 0,
            "advisories_truncated": False,
            "advisories": [{"id": f"GHSA-{i:04d}", "cvss": 5.0} for i in range(23)],
        },
    )
    assert len(many_adv) == 21
    assert many_adv_truncated is True


def test_signing_summary_elf_and_incomplete_apk() -> None:
    elf_signing = _build_signing_summary(
        {
            "binary": {
                "format": "elf",
                "slices": [{"index": 0, "format": "elf", "signed": False}],
            }
        }
    )
    assert elf_signing.signed is None
    assert elf_signing.status_label == "Not applicable (ELF)"

    apk_pending = _build_signing_summary(
        {
            "binary": {
                "format": "apk",
                "slices": [{"index": 0, "format": "elf", "abi": "arm64-v8a", "signed": False}],
            }
        }
    )
    assert apk_pending.signed is None
    assert apk_pending.status_label == "Not analyzed yet"

    apk_truncated = _build_signing_summary(
        {
            "binary": {
                "format": "apk",
                "slices": [{"index": 0, "format": "elf", "abi": "arm64-v8a", "signed": False}],
            },
            "android": {"package": "com.acme.app", "details_truncated": True},
        }
    )
    assert apk_truncated.signed is None
    assert apk_truncated.status_label == "Details truncated"

    apk_v1 = _build_signing_summary(
        {"android": {"signing": {"signed": True, "schemes": ["v1"], "certificates": []}}}
    )
    assert apk_v1.signed is True
    assert apk_v1.status_label == "Signed (v1 JAR only)"


def test_android_cleartext_status_matches_scanner_rules() -> None:
    nsc_under_28 = _build_android_panel(
        {
            "android": {
                "effective_target_sdk": 27,
                "uses_cleartext_traffic": False,
                "network_security_config": {
                    "parsed": True,
                    "base_cleartext_permitted": None,
                    "cleartext_domains": [],
                },
            }
        }
    )
    assert nsc_under_28 is not None
    assert (nsc_under_28.cleartext_state, nsc_under_28.cleartext_label) == (
        "warn",
        "Permitted (NSC default, API < 28)",
    )

    nsc_api_30 = _build_android_panel(
        {
            "android": {
                "effective_target_sdk": 30,
                "uses_cleartext_traffic": True,
                "network_security_config": {
                    "parsed": True,
                    "base_cleartext_permitted": None,
                    "cleartext_domains": [],
                },
            }
        }
    )
    assert nsc_api_30 is not None
    assert (nsc_api_30.cleartext_state, nsc_api_30.cleartext_label) == (
        "blocked",
        "Blocked (NSC default)",
    )

    nsc_domain_exc = _build_android_panel(
        {
            "android": {
                "effective_target_sdk": 34,
                "network_security_config": {
                    "parsed": True,
                    "base_cleartext_permitted": False,
                    "cleartext_domains": ["api.acme.example"],
                },
            }
        }
    )
    assert nsc_domain_exc is not None
    assert (nsc_domain_exc.cleartext_state, nsc_domain_exc.cleartext_label) == (
        "permitted",
        "Domain exceptions (NSC)",
    )

    nsc_loopback_only = _build_android_panel(
        {
            "android": {
                "effective_target_sdk": 34,
                "network_security_config": {
                    "parsed": True,
                    "base_cleartext_permitted": False,
                    "cleartext_domains": ["localhost", "10.0.2.2", "127.0.0.1"],
                },
            }
        }
    )
    assert nsc_loopback_only is not None
    assert (nsc_loopback_only.cleartext_state, nsc_loopback_only.cleartext_label) == (
        "blocked",
        "Blocked (NSC)",
    )

    truncated = _build_android_panel(
        {"android": {"effective_target_sdk": 27, "details_truncated": True}}
    )
    assert truncated is not None
    assert (truncated.cleartext_state, truncated.cleartext_label) == (
        "truncated",
        "Details truncated",
    )


def test_ios_get_task_allow_includes_mobileprovision_parity() -> None:
    mp_enabled = _build_ios_panel(
        {
            "ios": {
                "entitlements": {"present": True, "get_task_allow": False},
                "mobileprovision": {"get_task_allow": True},
            }
        }
    )
    assert mp_enabled is not None
    assert mp_enabled.entitlements is not None
    assert mp_enabled.entitlements.get_task_allow is True

    explicit_false = _build_ios_panel(
        {
            "ios": {
                "entitlements": {
                    "present": True,
                    "get_task_allow": False,
                    "explicit_get_task_allow": False,
                },
                "mobileprovision": {"get_task_allow": True},
            }
        }
    )
    assert explicit_false is not None
    assert explicit_false.entitlements is not None
    assert explicit_false.entitlements.get_task_allow is False

    mp_only = _build_ios_panel({"ios": {"mobileprovision": {"get_task_allow": True}}})
    assert mp_only is not None
    assert mp_only.entitlements is not None
    assert mp_only.entitlements.present is False
    assert mp_only.entitlements.get_task_allow is True
