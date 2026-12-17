"""Static Android APK SDK inventory and offline OSV Maven matching (#106, ADR 0045).

Standard library only (ADR 0017). Runs inside the `osv-scanner` sandbox image with
`/input/artifact` and `/data/osv` mounted read-only. Never executes, emulates, or decrypts the
artifact; inspects bounded ZIP metadata (`META-INF/*.version`, Gradle `dependencies.pb`,
Play/Firebase `.properties`, Maven `pom.properties`, and DEX `type_ids` package prefixes) and
queries `osv-scanner --offline` for known Maven advisories.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import zipfile
import zlib
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from attacksurf.sandbox_tools import deps
from attacksurf.sandbox_tools.detect import BinaryRejected, detect_binary

CONTRACT_VERSION = 1
EXIT_OK = deps.EXIT_OK
EXIT_REJECTED = deps.EXIT_REJECTED
EXIT_ERROR = deps.EXIT_ERROR

MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_CD_ENTRIES = 50_000
MAX_TOTAL_READ_BYTES = 64 * 1024 * 1024
MAX_DEX_FILES = 32
MAX_DEX_BYTES = 32 * 1024 * 1024
MAX_DEX_TYPES = 200_000
MAX_PROTO_BYTES = 4 * 1024 * 1024
MAX_PROTO_FIELDS = 200_000
MAX_PROPERTIES_BYTES = 256 * 1024
MAX_VERSION_FILE_BYTES = 4096
MAX_COMPRESSION_RATIO = 100
_RATIO_CHECK_MIN_BYTES = 1024 * 1024
MAX_SDKS = 300
MAX_PACKAGES = deps.MAX_PACKAGES
MAX_EVIDENCE_PATHS = 20
MAX_VERSIONS_PER_SDK = 8
MAX_STR_LEN = 256
MAX_VER_LEN = 128

_ZIP_SYMLINK_MODE = 0o120000
_ZIP_ENCRYPTED_FLAG = 0x1
_ZIP_READ_CHUNK = 65_536

_DEX_MIN_HEADER_BYTES = 112
_DEX_MAGIC_BYTES = 8
_DEX_ENDIAN_TAG = 0x12345678
_DEX_STRING_IDS_OFFSET = 56
_DEX_TYPE_IDS_OFFSET = 64
_MAX_DEX_DESC_SCAN_BYTES = 4096
_DEX_FILE_RE = re.compile(r"^classes\d*\.dex$")
_MAVEN_POM_RE = re.compile(r"^META-INF/maven/([^/]+)/([^/]+)/pom\.properties$")
_META_VERSION_RE = re.compile(r"^META-INF/([^/]+)\.version$")
_COORD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_VERSION_RE = re.compile(r"^[0-9][A-Za-z0-9._+-]{0,127}$")

_PROTO_VARINT = 0
_PROTO_FIXED64 = 1
_PROTO_BYTES = 2
_PROTO_FIXED32 = 5
_PROTO_MAX_DEPTH = 8
_PROTO_MAX_VARINT_BYTES = 10
_MAVEN_LIB_GROUP_FIELD = 1
_MAVEN_LIB_ARTIFACT_FIELD = 2
_MAVEN_LIB_VERSION_FIELD = 5
_MIN_POM_PARTS = 5

_DETECT_REASON_MAP = {
    "unknown_format": "unsupported_format",
    "not_apk_or_ipa": "unsupported_format",
    "ambiguous_zip": "unsupported_format",
    "zip_too_large": "unsupported_format",
    "truncated": "corrupt_binary",
    "bad_header": "corrupt_binary",
    "no_zip_end": "corrupt_binary",
}

_VERSION_STEM_ALIASES: dict[str, tuple[str, str]] = {
    "okhttp": ("com.squareup.okhttp3", "okhttp"),
    "okhttp3": ("com.squareup.okhttp3", "okhttp"),
    "okio": ("com.squareup.okio", "okio"),
    "retrofit": ("com.squareup.retrofit2", "retrofit"),
    "retrofit2": ("com.squareup.retrofit2", "retrofit"),
    "gson": ("com.google.code.gson", "gson"),
    "kotlinx_coroutines_core": ("org.jetbrains.kotlinx", "kotlinx-coroutines-core"),
    "kotlinx_coroutines_android": ("org.jetbrains.kotlinx", "kotlinx-coroutines-android"),
    "kotlinx_serialization_core": ("org.jetbrains.kotlinx", "kotlinx-serialization-core"),
    "kotlinx_serialization_json": ("org.jetbrains.kotlinx", "kotlinx-serialization-json"),
}

_AAR_PROPERTIES_GROUPS: tuple[tuple[str, str], ...] = (
    ("play-services-", "com.google.android.gms"),
    ("firebase-", "com.google.firebase"),
    ("transport-", "com.google.android.datatransport"),
)
_EXACT_AAR_PROPERTIES: dict[str, tuple[str, str]] = {
    "billing.properties": ("com.android.billingclient", "billing"),
    "integrity.properties": ("com.google.android.play", "integrity"),
    "recaptcha.properties": ("com.google.android.recaptcha", "recaptcha"),
}


@dataclass(frozen=True)
class _SdkSignature:
    dex_prefix: str
    name: str
    package: str | None
    category: str
    is_tracker: bool


# Curated SDK and privacy-tracker catalog ordered longest-prefix-first at lookup time.
_SDK_CATALOG: tuple[_SdkSignature, ...] = (
    # Ads (trackers)
    _SdkSignature(
        "com.google.android.gms.ads",
        "Google Mobile Ads",
        "com.google.android.gms:play-services-ads",
        "ads",
        True,
    ),
    _SdkSignature(
        "com.facebook.ads",
        "Meta Audience Network",
        "com.facebook.android:audience-network-sdk",
        "ads",
        True,
    ),
    _SdkSignature("com.unity3d.ads", "Unity Ads", "com.unity3d.ads:unity-ads", "ads", True),
    _SdkSignature("com.applovin", "AppLovin", "com.applovin:applovin-sdk", "ads", True),
    _SdkSignature("com.ironsource", "ironSource", "com.ironsource.sdk:mediationsdk", "ads", True),
    _SdkSignature(
        "com.bytedance.sdk.openadsdk",
        "Pangle Ads",
        "com.pangle.global:ads-sdk",
        "ads",
        True,
    ),
    _SdkSignature("com.chartboost.sdk", "Chartboost", None, "ads", True),
    _SdkSignature("com.vungle", "Liftoff Vungle", "com.vungle:vungle-ads", "ads", True),
    _SdkSignature("com.inmobi", "InMobi", "com.inmobi.monetization:inmobi-ads", "ads", True),
    _SdkSignature("com.startapp", "Start.io", "com.startapp:inapp-sdk", "ads", True),
    # Analytics & attribution (trackers)
    _SdkSignature(
        "com.google.firebase.analytics",
        "Firebase Analytics",
        "com.google.firebase:firebase-analytics",
        "analytics",
        True,
    ),
    _SdkSignature(
        "com.google.android.gms.measurement",
        "Google Analytics for Firebase",
        "com.google.android.gms:play-services-measurement",
        "analytics",
        True,
    ),
    _SdkSignature(
        "com.facebook.appevents",
        "Meta App Events",
        "com.facebook.android:facebook-core",
        "analytics",
        True,
    ),
    _SdkSignature(
        "com.appsflyer", "AppsFlyer", "com.appsflyer:af-android-sdk", "attribution", True
    ),
    _SdkSignature("com.adjust.sdk", "Adjust", "com.adjust.sdk:adjust-android", "attribution", True),
    _SdkSignature(
        "io.branch.referral", "Branch", "io.branch.sdk.android:library", "attribution", True
    ),
    _SdkSignature(
        "com.amplitude", "Amplitude", "com.amplitude:analytics-android", "analytics", True
    ),
    _SdkSignature(
        "com.mixpanel.android",
        "Mixpanel",
        "com.mixpanel.android:mixpanel-android",
        "analytics",
        True,
    ),
    _SdkSignature(
        "com.segment.analytics",
        "Segment",
        "com.segment.analytics.android:analytics",
        "analytics",
        True,
    ),
    _SdkSignature(
        "com.flurry.android", "Flurry", "com.flurry.android:analytics", "analytics", True
    ),
    _SdkSignature("com.braze", "Braze", "com.braze:android-sdk-ui", "analytics", True),
    _SdkSignature("com.appboy", "Braze (Appboy)", "com.appboy:android-sdk-ui", "analytics", True),
    _SdkSignature(
        "com.clevertap.android",
        "CleverTap",
        "com.clevertap.android:clevertap-android-sdk",
        "analytics",
        True,
    ),
    _SdkSignature("com.kochava.tracker", "Kochava", None, "attribution", True),
    _SdkSignature("com.singular.sdk", "Singular", None, "attribution", True),
    # Crash reporting & telemetry (trackers)
    _SdkSignature(
        "com.google.firebase.crashlytics",
        "Firebase Crashlytics",
        "com.google.firebase:firebase-crashlytics",
        "crash_reporting",
        True,
    ),
    _SdkSignature("io.sentry", "Sentry", "io.sentry:sentry-android", "crash_reporting", True),
    _SdkSignature(
        "com.bugsnag.android", "Bugsnag", "com.bugsnag:bugsnag-android", "crash_reporting", True
    ),
    _SdkSignature(
        "com.datadog.android",
        "Datadog RUM",
        "com.datadoghq:dd-sdk-android",
        "crash_reporting",
        True,
    ),
    _SdkSignature(
        "com.newrelic.agent.android",
        "New Relic",
        "com.newrelic.agent.android:android-agent",
        "crash_reporting",
        True,
    ),
    # Push
    _SdkSignature("com.onesignal", "OneSignal", "com.onesignal:OneSignal", "push", True),
    _SdkSignature(
        "com.google.firebase.messaging",
        "Firebase Cloud Messaging",
        "com.google.firebase:firebase-messaging",
        "push",
        False,
    ),
    # Core / Networking / Serialization / Crypto / Storage / Payments
    _SdkSignature("okhttp3", "OkHttp", "com.squareup.okhttp3:okhttp", "networking", False),
    _SdkSignature("okio", "Okio", "com.squareup.okio:okio", "networking", False),
    _SdkSignature("retrofit2", "Retrofit", "com.squareup.retrofit2:retrofit", "networking", False),
    _SdkSignature("com.android.volley", "Volley", "com.android.volley:volley", "networking", False),
    _SdkSignature("io.ktor", "Ktor", "io.ktor:ktor-client-core", "networking", False),
    _SdkSignature("com.bumptech.glide", "Glide", "com.github.bumptech.glide:glide", "ui", False),
    _SdkSignature("com.squareup.picasso", "Picasso", "com.squareup.picasso:picasso", "ui", False),
    _SdkSignature("coil", "Coil", "io.coil-kt:coil", "ui", False),
    _SdkSignature("com.google.gson", "Gson", "com.google.code.gson:gson", "serialization", False),
    _SdkSignature(
        "com.squareup.moshi", "Moshi", "com.squareup.moshi:moshi", "serialization", False
    ),
    _SdkSignature(
        "com.fasterxml.jackson",
        "Jackson",
        "com.fasterxml.jackson.core:jackson-databind",
        "serialization",
        False,
    ),
    _SdkSignature(
        "org.bouncycastle", "BouncyCastle", "org.bouncycastle:bcprov-jdk15on", "crypto", False
    ),
    _SdkSignature("org.conscrypt", "Conscrypt", "org.conscrypt:conscrypt-android", "crypto", False),
    _SdkSignature("io.reactivex", "RxJava", "io.reactivex.rxjava3:rxjava", "async", False),
    _SdkSignature("io.realm", "Realm", None, "database", False),
    _SdkSignature("com.tencent.mmkv", "MMKV", "com.tencent:mmkv", "database", False),
    _SdkSignature(
        "com.android.billingclient",
        "Google Play Billing",
        "com.android.billingclient:billing",
        "payments",
        False,
    ),
    _SdkSignature("androidx.webkit", "AndroidX WebKit", "androidx.webkit:webkit", "ui", False),
    _SdkSignature(
        "org.apache.logging.log4j",
        "Apache Log4j",
        "org.apache.logging.log4j:log4j-core",
        "logging",
        False,
    ),
)

_SORTED_DEX_SIGNATURES: tuple[_SdkSignature, ...] = tuple(
    sorted(_SDK_CATALOG, key=lambda sig: len(sig.dex_prefix), reverse=True)
)

_MAVEN_METADATA: dict[str, tuple[str, str, bool]] = {
    sig.package.lower(): (sig.name, sig.category, sig.is_tracker)
    for sig in _SDK_CATALOG
    if sig.package is not None
}
_MAVEN_METADATA.update(
    {
        "com.facebook.android:facebook-android-sdk": ("Facebook SDK", "analytics", True),
        "com.facebook.android:facebook-applinks": ("Facebook AppLinks", "attribution", True),
        "com.google.android.gms:play-services-ads-lite": ("Google Mobile Ads Lite", "ads", True),
        "com.google.android.gms:play-services-analytics": ("Google Analytics", "analytics", True),
        "com.google.android.gms:play-services-measurement-api": (
            "Google Analytics for Firebase",
            "analytics",
            True,
        ),
        "com.google.firebase:firebase-analytics-ktx": ("Firebase Analytics", "analytics", True),
        "com.google.firebase:firebase-crashlytics-ktx": (
            "Firebase Crashlytics",
            "crash_reporting",
            True,
        ),
        "com.google.firebase:firebase-perf": (
            "Firebase Performance",
            "crash_reporting",
            True,
        ),
    }
)


class _SdkOutcome(Exception):
    """Maps wrapper failures cleanly to `(exit_code, status, reason)` with contract v1."""

    def __init__(self, exit_code: int, status: str, reason: str) -> None:
        super().__init__(reason)
        self.exit_code = exit_code
        self.status = status
        self.reason = reason

    def to_payload(self) -> tuple[int, dict[str, Any]]:
        return self.exit_code, {
            "version": CONTRACT_VERSION,
            "status": self.status,
            "reason": self.reason,
        }


@dataclass
class _SdkRecord:
    key: str
    name: str
    package: str | None
    category: str
    is_tracker: bool
    versions: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    evidence_paths: set[str] = field(default_factory=set)


@dataclass
class _BuildMetadata:
    agp_version: str | None = None
    build_system: str | None = None
    build_system_version: str | None = None
    kotlin_version: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "agp_version": self.agp_version,
            "build_system": self.build_system,
            "build_system_version": self.build_system_version,
            "kotlin_version": self.kotlin_version,
        }


def _open_no_follow(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def _clean_str(value: object, *, max_len: int = MAX_STR_LEN) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = "".join(ch for ch in value if ch.isprintable()).strip()
    return cleaned[:max_len] if cleaned else None


def _is_valid_coord(value: str) -> bool:
    return bool(_COORD_RE.fullmatch(value))


def _is_valid_version(value: str) -> bool:
    return bool(_VERSION_RE.fullmatch(value))


def _is_safe_zip_member(info: zipfile.ZipInfo) -> bool:
    name = info.filename
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        return False
    mode = (info.external_attr >> 16) & 0o170000
    if mode == _ZIP_SYMLINK_MODE:
        return False
    return not any(part in {"", ".", ".."} for part in name.split("/"))


def _preflight_zip_member(
    info: zipfile.ZipInfo,
    *,
    max_bytes: int,
    budget_remaining: int,
) -> int:
    if info.is_dir() or not _is_safe_zip_member(info) or (info.flag_bits & _ZIP_ENCRYPTED_FLAG):
        raise _SdkOutcome(EXIT_REJECTED, "rejected", "corrupt_binary")
    if info.file_size > max_bytes or info.file_size > budget_remaining:
        raise _SdkOutcome(EXIT_REJECTED, "rejected", "input_too_large")
    compressed = max(1, info.compress_size)
    if (
        info.compress_size == 0 and info.file_size > 0 and info.compress_type != zipfile.ZIP_STORED
    ) or (
        info.file_size > _RATIO_CHECK_MIN_BYTES
        and info.file_size > compressed * MAX_COMPRESSION_RATIO
    ):
        raise _SdkOutcome(EXIT_REJECTED, "rejected", "ratio_cap")
    return compressed


def _read_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_bytes: int,
    budget_remaining: int,
) -> tuple[bytes, int]:
    compressed = _preflight_zip_member(info, max_bytes=max_bytes, budget_remaining=budget_remaining)
    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info, "r") as stream:
            while chunk := stream.read(_ZIP_READ_CHUNK):
                total += len(chunk)
                if total > _RATIO_CHECK_MIN_BYTES and total > compressed * MAX_COMPRESSION_RATIO:
                    raise _SdkOutcome(EXIT_REJECTED, "rejected", "ratio_cap")
                if total > max_bytes or total > budget_remaining:
                    raise _SdkOutcome(EXIT_REJECTED, "rejected", "input_too_large")
                chunks.append(chunk)
    except NotImplementedError as exc:
        raise _SdkOutcome(EXIT_REJECTED, "rejected", "unsupported_method") from exc
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError) as exc:
        raise _SdkOutcome(EXIT_REJECTED, "rejected", "corrupt_binary") from exc
    return b"".join(chunks), total


def _classify_maven_package(group_id: str, artifact_id: str) -> tuple[str, str, bool]:
    coord = f"{group_id}:{artifact_id}"
    known = _MAVEN_METADATA.get(coord.lower())
    if known is not None:
        return known
    gl = group_id.lower()
    al = artifact_id.lower()
    result = (artifact_id, "library", False)
    if gl == "com.google.android.gms" and "ads" in al:
        result = (artifact_id, "ads", True)
    elif gl == "com.google.android.gms" and "measurement" in al:
        result = (artifact_id, "analytics", True)
    elif gl == "com.google.firebase" and ("analytics" in al or "crashlytics" in al):
        cat = "crash_reporting" if "crashlytics" in al else "analytics"
        result = (artifact_id, cat, True)
    elif gl.startswith("androidx."):
        result = (f"AndroidX ({artifact_id})", "androidx", False)
    elif gl.startswith("org.jetbrains.kotlin"):
        result = (f"Kotlin ({artifact_id})", "language_runtime", False)
    return result


def _record_maven_lib(
    records: dict[str, _SdkRecord],
    *,
    group_id: str,
    artifact_id: str,
    version: str | None,
    source: str,
    evidence_path: str,
) -> None:
    if not (_is_valid_coord(group_id) and _is_valid_coord(artifact_id)):
        return
    if version is not None and not _is_valid_version(version):
        return
    coord = f"{group_id}:{artifact_id}"
    key = f"maven:{coord}"
    name, category, is_tracker = _classify_maven_package(group_id, artifact_id)
    rec = records.get(key)
    if rec is None:
        rec = _SdkRecord(
            key=key,
            name=name,
            package=coord,
            category=category,
            is_tracker=is_tracker,
        )
        records[key] = rec
    if version is not None:
        cleaned_version = version[:MAX_VER_LEN]
        if cleaned_version not in rec.versions:
            if len(rec.versions) >= MAX_VERSIONS_PER_SDK:
                raise _SdkOutcome(EXIT_REJECTED, "rejected", "too_many_packages")
            rec.versions.add(cleaned_version)
    rec.sources.add(source)
    if len(rec.evidence_paths) < MAX_EVIDENCE_PATHS:
        rec.evidence_paths.add(evidence_path[:MAX_STR_LEN])


def _record_dex_signature(
    records: dict[str, _SdkRecord],
    sig: _SdkSignature,
    *,
    dex_path: str,
) -> None:
    if sig.package is not None:
        key = f"maven:{sig.package}"
    else:
        slug = re.sub(r"[^a-z0-9]+", "-", sig.name.lower()).strip("-")
        key = f"dex:{slug}"
    rec = records.get(key)
    if rec is None:
        rec = _SdkRecord(
            key=key,
            name=sig.name,
            package=sig.package,
            category=sig.category,
            is_tracker=sig.is_tracker,
        )
        records[key] = rec
    rec.sources.add("dex_package")
    if len(rec.evidence_paths) < MAX_EVIDENCE_PATHS:
        rec.evidence_paths.add(dex_path[:MAX_STR_LEN])


def _parse_version_stem(stem: str) -> tuple[str, str] | None:
    alias = _VERSION_STEM_ALIASES.get(stem.lower())
    if alias is not None:
        return alias
    if "_" not in stem:
        return None
    if "." in stem:
        last_dot = stem.rfind(".")
        sep = stem.find("_", last_dot + 1)
        if sep <= 0:
            return None
        group_id, artifact_id = stem[:sep], stem[sep + 1 :]
    elif stem.count("_") == 1:
        group_id, artifact_id = stem.split("_", 1)
    else:
        return None
    if _is_valid_coord(group_id) and _is_valid_coord(artifact_id):
        return group_id, artifact_id
    return None


def _parse_meta_inf_version(
    records: dict[str, _SdkRecord], *, path: str, stem: str, raw: bytes
) -> None:
    coords = _parse_version_stem(stem)
    if coords is None:
        return
    text = raw.decode("utf-8", errors="replace")
    version: str | None = None
    for line in text.splitlines():
        cleaned = _clean_str(line, max_len=MAX_VER_LEN)
        if cleaned:
            version = cleaned
            break
    if version is None or not _is_valid_version(version):
        return
    _record_maven_lib(
        records,
        group_id=coords[0],
        artifact_id=coords[1],
        version=version,
        source="meta_inf_version",
        evidence_path=path,
    )


def _parse_properties(raw: bytes) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "!")):
            continue
        if "=" in stripped:
            key, val = stripped.split("=", 1)
        elif ":" in stripped:
            key, val = stripped.split(":", 1)
        else:
            continue
        k = key.strip()
        v = val.strip().replace("\\:", ":").replace("\\=", "=")
        if k:
            props[k] = v
    return props


def _parse_aar_properties(records: dict[str, _SdkRecord], *, path: str, raw: bytes) -> None:
    filename = Path(path).name
    props = _parse_properties(raw)
    version = _clean_str(props.get("version"), max_len=MAX_VER_LEN)
    if version is None or not _is_valid_version(version):
        return

    exact = _EXACT_AAR_PROPERTIES.get(filename)
    if exact is not None:
        group_id, artifact_id = exact
    else:
        client = _clean_str(props.get("client")) or filename.removesuffix(".properties")
        group_id = ""
        for prefix, grp in _AAR_PROPERTIES_GROUPS:
            if client.startswith(prefix):
                group_id = grp
                break
        if not group_id:
            return
        artifact_id = client
    _record_maven_lib(
        records,
        group_id=group_id,
        artifact_id=artifact_id,
        version=version,
        source="gradle_metadata",
        evidence_path=path,
    )


def _parse_pom_properties(records: dict[str, _SdkRecord], *, path: str, raw: bytes) -> None:
    props = _parse_properties(raw)
    parts = path.split("/")
    fallback_group = parts[2] if len(parts) == _MIN_POM_PARTS else None
    fallback_artifact = parts[3] if len(parts) == _MIN_POM_PARTS else None
    group_id = _clean_str(props.get("groupId")) or fallback_group
    artifact_id = _clean_str(props.get("artifactId")) or fallback_artifact
    version = _clean_str(props.get("version"), max_len=MAX_VER_LEN)
    if not group_id or not artifact_id or not version:
        return
    _record_maven_lib(
        records,
        group_id=group_id,
        artifact_id=artifact_id,
        version=version,
        source="pom_properties",
        evidence_path=path,
    )


def _read_varint(buf: bytes, pos: int) -> tuple[int, int] | None:
    value = 0
    shift = 0
    for _ in range(_PROTO_MAX_VARINT_BYTES):
        if pos >= len(buf):
            return None
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
        shift += 7
    return None


def _read_one_proto_field(
    buf: bytes, pos: int, end: int
) -> tuple[int, int, int | bytes, int] | None:
    tag_res = _read_varint(buf, pos)
    if tag_res is None:
        return None
    tag, pos = tag_res
    field_num = tag >> 3
    wire_type = tag & 0x7
    if field_num == 0:
        return None
    parsed: tuple[int, int, int | bytes, int] | None = None
    if wire_type == _PROTO_VARINT:
        val_res = _read_varint(buf, pos)
        if val_res is not None:
            parsed = (field_num, wire_type, val_res[0], val_res[1])
    elif wire_type == _PROTO_FIXED64 and pos + 8 <= end:
        parsed = (field_num, wire_type, 0, pos + 8)
    elif wire_type == _PROTO_FIXED32 and pos + 4 <= end:
        parsed = (field_num, wire_type, 0, pos + 4)
    elif wire_type == _PROTO_BYTES:
        len_res = _read_varint(buf, pos)
        if len_res is not None and len_res[1] + len_res[0] <= end:
            length, data_pos = len_res
            parsed = (field_num, wire_type, buf[data_pos : data_pos + length], data_pos + length)
    return parsed


def _iter_proto_fields(buf: bytes) -> Iterator[tuple[int, int, int | bytes]]:
    pos = 0
    count = 0
    end = len(buf)
    while pos < end:
        if count >= MAX_PROTO_FIELDS:
            raise _SdkOutcome(EXIT_REJECTED, "rejected", "input_too_large")
        count += 1
        item = _read_one_proto_field(buf, pos, end)
        if item is None:
            return
        field_num, wire_type, value, pos = item
        yield field_num, wire_type, value


def _parse_maven_library_proto(buf: bytes) -> tuple[str, str, str] | None:
    group_id: str | None = None
    artifact_id: str | None = None
    version: str | None = None
    for field_num, wire_type, payload in _iter_proto_fields(buf):
        if wire_type != _PROTO_BYTES or not isinstance(payload, bytes):
            continue
        text = _clean_str(payload.decode("utf-8", errors="replace"))
        if text is None:
            continue
        if field_num == _MAVEN_LIB_GROUP_FIELD:
            group_id = text
        elif field_num == _MAVEN_LIB_ARTIFACT_FIELD:
            artifact_id = text
        elif field_num == _MAVEN_LIB_VERSION_FIELD:
            # MavenLibrary: 1=group_id, 2=artifact_id, 3=packaging, 4=classifier, 5=version
            version = text[:MAX_VER_LEN]
    if group_id and artifact_id and version:
        return group_id, artifact_id, version
    return None


def _parse_dependencies_pb(
    records: dict[str, _SdkRecord], *, path: str, raw: bytes, depth: int = 0
) -> None:
    if depth > _PROTO_MAX_DEPTH:
        raise _SdkOutcome(EXIT_REJECTED, "rejected", "input_too_large")
    for top_field, top_wire, lib_bytes in _iter_proto_fields(raw):
        if top_field != 1 or top_wire != _PROTO_BYTES or not isinstance(lib_bytes, bytes):
            continue
        for lib_field, lib_wire, maven_bytes in _iter_proto_fields(lib_bytes):
            if lib_field != 1 or lib_wire != _PROTO_BYTES or not isinstance(maven_bytes, bytes):
                continue
            coords = _parse_maven_library_proto(maven_bytes)
            if coords is None:
                continue
            _record_maven_lib(
                records,
                group_id=coords[0],
                artifact_id=coords[1],
                version=coords[2],
                source="gradle_metadata",
                evidence_path=path,
            )


def _parse_app_metadata(meta: _BuildMetadata, raw: bytes) -> None:
    props = _parse_properties(raw)
    if agp := _clean_str(props.get("androidGradlePluginVersion"), max_len=64):
        meta.agp_version = agp
        if meta.build_system is None:
            meta.build_system = "Gradle"


def _extract_target_metadata(meta: _BuildMetadata, target: Mapping[str, Any]) -> None:
    if meta.kotlin_version is None and (kv := _clean_str(target.get("kotlinVersion"), max_len=64)):
        meta.kotlin_version = kv
    extras = target.get("extras")
    if not isinstance(extras, dict):
        return
    for section in ("android", "jvm"):
        sub = extras.get(section)
        if (
            isinstance(sub, dict)
            and meta.agp_version is None
            and (agp := _clean_str(sub.get("agpVersion"), max_len=64))
        ):
            meta.agp_version = agp


def _parse_kotlin_tooling_metadata(meta: _BuildMetadata, raw: bytes) -> None:
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return
    if not isinstance(parsed, dict):
        return
    if bs := _clean_str(parsed.get("buildSystem"), max_len=64):
        meta.build_system = bs
    if bsv := _clean_str(parsed.get("buildSystemVersion"), max_len=64):
        meta.build_system_version = bsv
    if kv := _clean_str(parsed.get("kotlinVersion"), max_len=64):
        meta.kotlin_version = kv
    targets = parsed.get("projectTargets")
    if isinstance(targets, list):
        for item in targets:
            if isinstance(item, dict):
                _extract_target_metadata(meta, item)


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            return 0, len(data)
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return value, pos
        shift += 7
    return value, pos


def _decode_dex_string(
    data: bytes, string_ids_off: int, string_ids_size: int, idx: int
) -> str | None:
    if idx < 0 or idx >= string_ids_size:
        return None
    off = struct.unpack_from("<I", data, string_ids_off + idx * 4)[0]
    if off >= len(data):
        return None
    _, str_start = _read_uleb128(data, off)
    end = data.find(b"\x00", str_start, min(len(data), str_start + _MAX_DEX_DESC_SCAN_BYTES))
    if end < 0:
        end = min(len(data), str_start + _MAX_DEX_DESC_SCAN_BYTES)
    return data[str_start:end].decode("utf-8", errors="replace")


def _match_dex_prefix(pkg_name: str) -> _SdkSignature | None:
    for sig in _SORTED_DEX_SIGNATURES:
        prefix = sig.dex_prefix
        if pkg_name == prefix or pkg_name.startswith(prefix + "."):
            return sig
    return None


def _parse_dex_types(records: dict[str, _SdkRecord], *, path: str, data: bytes) -> None:
    if len(data) < _DEX_MIN_HEADER_BYTES:
        return
    magic = data[:_DEX_MAGIC_BYTES]
    if not (
        magic.startswith(b"dex\n") and magic.endswith(b"\x00") and len(magic) == _DEX_MAGIC_BYTES
    ):
        return
    endian_tag = struct.unpack_from("<I", data, 40)[0]
    if endian_tag != _DEX_ENDIAN_TAG:
        return
    string_ids_size, string_ids_off = struct.unpack_from("<2I", data, _DEX_STRING_IDS_OFFSET)
    type_ids_size, type_ids_off = struct.unpack_from("<2I", data, _DEX_TYPE_IDS_OFFSET)
    if (
        string_ids_size == 0
        or type_ids_size == 0
        or string_ids_off + string_ids_size * 4 > len(data)
        or type_ids_off + type_ids_size * 4 > len(data)
    ):
        return
    if type_ids_size > MAX_DEX_TYPES:
        raise _SdkOutcome(EXIT_REJECTED, "rejected", "input_too_large")

    type_indices = struct.unpack_from(f"<{type_ids_size}I", data, type_ids_off)
    seen_pkgs: set[str] = set()
    matched_sigs: set[str] = set()

    for desc_idx in type_indices:
        raw_desc = _decode_dex_string(data, string_ids_off, string_ids_size, desc_idx)
        if not raw_desc:
            continue
        desc = raw_desc.lstrip("[")
        if not (desc.startswith("L") and desc.endswith(";")):
            continue
        internal_name = desc[1:-1]
        if "/" not in internal_name:
            continue
        pkg = internal_name.rsplit("/", 1)[0].replace("/", ".")
        if pkg in seen_pkgs:
            continue
        seen_pkgs.add(pkg)
        sig = _match_dex_prefix(pkg)
        if sig is not None and sig.dex_prefix not in matched_sigs:
            matched_sigs.add(sig.dex_prefix)
            _record_dex_signature(records, sig, dex_path=path)


def _is_aar_properties_entry(name: str) -> bool:
    if not name.endswith(".properties"):
        return False
    base = Path(name).name
    if name not in {base, f"META-INF/{base}"}:
        return False
    if base in _EXACT_AAR_PROPERTIES:
        return True
    return any(base.startswith(prefix) for prefix, _ in _AAR_PROPERTIES_GROUPS)


def _is_dependencies_pb_entry(name: str) -> bool:
    if name == "BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb":
        return True
    return name.startswith("META-INF/") and name.endswith("/dependencies.pb")


def _process_metadata_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    records: dict[str, _SdkRecord],
    build_meta: _BuildMetadata,
    budget: int,
) -> int:
    name = info.filename
    consumed = 0
    if match := _META_VERSION_RE.fullmatch(name):
        raw, consumed = _read_zip_member(
            zf, info, max_bytes=MAX_VERSION_FILE_BYTES, budget_remaining=budget
        )
        _parse_meta_inf_version(records, path=name, stem=match.group(1), raw=raw)
    elif _is_dependencies_pb_entry(name):
        raw, consumed = _read_zip_member(
            zf, info, max_bytes=MAX_PROTO_BYTES, budget_remaining=budget
        )
        _parse_dependencies_pb(records, path=name, raw=raw)
    elif _MAVEN_POM_RE.fullmatch(name):
        raw, consumed = _read_zip_member(
            zf, info, max_bytes=MAX_PROPERTIES_BYTES, budget_remaining=budget
        )
        _parse_pom_properties(records, path=name, raw=raw)
    elif _is_aar_properties_entry(name):
        raw, consumed = _read_zip_member(
            zf, info, max_bytes=MAX_PROPERTIES_BYTES, budget_remaining=budget
        )
        _parse_aar_properties(records, path=name, raw=raw)
    elif name == "META-INF/com/android/build/gradle/app-metadata.properties":
        raw, consumed = _read_zip_member(
            zf, info, max_bytes=MAX_PROPERTIES_BYTES, budget_remaining=budget
        )
        _parse_app_metadata(build_meta, raw)
    elif name == "kotlin-tooling-metadata.json":
        raw, consumed = _read_zip_member(
            zf, info, max_bytes=MAX_PROPERTIES_BYTES, budget_remaining=budget
        )
        _parse_kotlin_tooling_metadata(build_meta, raw)
    return max(0, budget - consumed)


def _extract_from_apk(apk_path: Path) -> tuple[dict[str, _SdkRecord], _BuildMetadata]:
    records: dict[str, _SdkRecord] = {}
    build_meta = _BuildMetadata()
    budget = MAX_TOTAL_READ_BYTES

    try:
        with (
            open(apk_path, "rb", opener=_open_no_follow) as source,
            zipfile.ZipFile(source, "r") as zf,
        ):
            infos = zf.infolist()
            if len(infos) > MAX_CD_ENTRIES:
                raise _SdkOutcome(EXIT_REJECTED, "rejected", "unsupported_format")
            # Validate all ZIP member names first so unsafe entries never slip past unchecked.
            for info in infos:
                if not info.is_dir() and not _is_safe_zip_member(info):
                    raise _SdkOutcome(EXIT_REJECTED, "rejected", "corrupt_binary")

            dex_infos: list[zipfile.ZipInfo] = []
            for info in infos:
                if info.is_dir():
                    continue
                if _DEX_FILE_RE.fullmatch(info.filename):
                    dex_infos.append(info)
                else:
                    budget = _process_metadata_entry(
                        zf, info, records=records, build_meta=build_meta, budget=budget
                    )

            if len(dex_infos) > MAX_DEX_FILES:
                raise _SdkOutcome(EXIT_REJECTED, "rejected", "input_too_large")

            for info in sorted(dex_infos, key=lambda item: item.filename):
                raw, consumed = _read_zip_member(
                    zf, info, max_bytes=MAX_DEX_BYTES, budget_remaining=budget
                )
                budget = max(0, budget - consumed)
                _parse_dex_types(records, path=info.filename, data=raw)
    except zipfile.BadZipFile as exc:
        raise _SdkOutcome(EXIT_REJECTED, "rejected", "corrupt_binary") from exc
    return records, build_meta


def _collect_maven_queries(records: Mapping[str, _SdkRecord]) -> list[tuple[str, str, str]]:
    triples: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for rec in sorted(records.values(), key=lambda item: item.key):
        if rec.package is None or ":" not in rec.package:
            continue
        group_id, artifact_id = rec.package.split(":", 1)
        for version in sorted(rec.versions):
            triple = (group_id, artifact_id, version)
            if triple not in seen:
                if len(triples) >= MAX_PACKAGES:
                    raise _SdkOutcome(EXIT_REJECTED, "rejected", "too_many_packages")
                seen.add(triple)
                triples.append(triple)
    return triples


def _write_synthetic_pom(osv_dir: Path, coords: Sequence[tuple[str, str, str]]) -> None:
    osv_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        '<project xmlns="http://maven.apache.org/POM/4.0.0">',
        "  <modelVersion>4.0.0</modelVersion>",
        "  <groupId>attacksurf.synthetic</groupId>",
        "  <artifactId>apk-sdks</artifactId>",
        "  <version>1.0.0</version>",
        "  <dependencies>",
    ]
    for group_id, artifact_id, version in coords:
        lines.extend(
            [
                "    <dependency>",
                f"      <groupId>{xml_escape(group_id)}</groupId>",
                f"      <artifactId>{xml_escape(artifact_id)}</artifactId>",
                f"      <version>{xml_escape(version)}</version>",
                "    </dependency>",
            ]
        )
    lines.extend(["  </dependencies>", "</project>", ""])
    (osv_dir / "pom.xml").write_text("\n".join(lines), encoding="utf-8")


def _parse_osv_maven_report(report_path: Path) -> list[dict[str, Any]]:
    try:
        results = deps._load_report_results(report_path)
    except deps._WrapperOutcome as exc:
        raise _SdkOutcome(exc.exit_code, exc.status, exc.reason) from exc

    packages: list[dict[str, Any]] = []
    for result_item in results:
        if not isinstance(result_item, Mapping):
            raise _SdkOutcome(EXIT_ERROR, "error", "invalid_report")
        pkg_items = result_item.get("packages")
        if not isinstance(pkg_items, list):
            raise _SdkOutcome(EXIT_ERROR, "error", "invalid_report")
        for pkg_entry in pkg_items:
            parsed_pkg = _parse_one_maven_package(pkg_entry)
            if parsed_pkg is None:
                continue
            packages.append(parsed_pkg)
            if len(packages) > MAX_PACKAGES:
                raise _SdkOutcome(EXIT_REJECTED, "rejected", "too_many_findings")
    return packages


def _parse_one_maven_package(pkg_entry: object) -> dict[str, Any] | None:
    if not isinstance(pkg_entry, Mapping):
        raise _SdkOutcome(EXIT_ERROR, "error", "invalid_report")
    pkg_info = pkg_entry.get("package")
    if not isinstance(pkg_info, Mapping):
        raise _SdkOutcome(EXIT_ERROR, "error", "invalid_report")
    eco = pkg_info.get("ecosystem")
    name = pkg_info.get("name")
    version = pkg_info.get("version")
    if (
        eco != "Maven"
        or not isinstance(name, str)
        or not name.strip()
        or not isinstance(version, str)
        or not version.strip()
    ):
        return None
    try:
        advisories = deps._parse_advisories(pkg_entry, ecosystem="Maven", pkg_name=name.strip())
    except deps._WrapperOutcome as exc:
        raise _SdkOutcome(exc.exit_code, exc.status, exc.reason) from exc
    if not advisories:
        return None
    return {
        "ecosystem": "Maven",
        "name": name.strip()[:256],
        "version": version.strip()[:MAX_VER_LEN],
        "advisories": advisories,
    }


def _run_osv_maven(
    *,
    scratch_dir: Path,
    osv_dir: Path,
    report_path: Path,
    snapshot_dir: Path,
    osv_bin: Path,
) -> list[dict[str, Any]]:
    config_path = scratch_dir / deps.OSV_TRUSTED_CONFIG_NAME
    try:
        config_path.write_text(deps.OSV_TRUSTED_CONFIG, encoding="utf-8")
        config_path.chmod(0o644)
    except OSError as exc:
        raise _SdkOutcome(EXIT_ERROR, "error", "io_error") from exc

    cmd = [
        str(osv_bin),
        "scan",
        "source",
        "--offline",
        "--no-resolve",
        "--no-call-analysis=all",
        "--no-ignore",
        "--allow-no-lockfiles",
        "--config",
        str(config_path),
        "--x-no-default-plugins",
        "--x-plugins",
        "java/pomxml",
        "--format",
        "json",
        "--output-file",
        str(report_path),
        str(osv_dir),
    ]
    try:
        completed = subprocess.run(  # noqa: S603 (fixed osv-scanner invocation, scrubbed env)
            cmd,
            cwd=str(scratch_dir),
            env=deps._clean_env(scratch_dir, snapshot_dir),
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise _SdkOutcome(EXIT_ERROR, "error", "tool_failed") from exc
    if completed.returncode not in {0, 1}:
        raise _SdkOutcome(EXIT_ERROR, "error", "tool_failed")
    return _parse_osv_maven_report(report_path)


def _serialize_sdks(
    records: Mapping[str, _SdkRecord],
    vulnerable_names: set[str],
) -> tuple[list[dict[str, Any]], bool]:
    ordered = sorted(
        records.values(),
        key=lambda rec: (
            rec.package is None or rec.package not in vulnerable_names,
            not rec.is_tracker,
            not bool(rec.versions),
            rec.name.lower(),
            rec.key,
        ),
    )
    truncated = len(ordered) > MAX_SDKS
    items = [
        {
            "name": rec.name[:MAX_STR_LEN],
            "package": rec.package[:MAX_STR_LEN] if rec.package is not None else None,
            "versions": sorted(rec.versions)[:MAX_VERSIONS_PER_SDK],
            "category": rec.category,
            "is_tracker": rec.is_tracker,
            "sources": sorted(rec.sources),
            "evidence_paths": sorted(rec.evidence_paths)[:MAX_EVIDENCE_PATHS],
        }
        for rec in ordered[:MAX_SDKS]
    ]
    return items, truncated


def _detect_apk_or_passthrough(artifact: Path) -> str | None:
    try:
        with open(artifact, "rb", opener=_open_no_follow) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise _SdkOutcome(EXIT_ERROR, "error", "io_error")
            if info.st_size > MAX_INPUT_BYTES:
                raise _SdkOutcome(EXIT_REJECTED, "rejected", "input_too_large")
        facts = detect_binary(artifact)
    except BinaryRejected as rejected:
        reason = _DETECT_REASON_MAP.get(rejected.reason, "corrupt_binary")
        raise _SdkOutcome(EXIT_REJECTED, "rejected", reason) from rejected
    except OSError as exc:
        raise _SdkOutcome(EXIT_ERROR, "error", "io_error") from exc

    fmt = str(facts.get("format", ""))
    return None if fmt == "apk" else fmt


def analyze_android_sdks(
    artifact: Path,
    *,
    scratch_dir: Path = deps.DEFAULT_SCRATCH_DIR,
    osv_bin: Path = deps.DEFAULT_OSV_BIN,
    osv_db_dir: Path = deps.DEFAULT_OSV_DB_DIR,
    now: datetime | None = None,
    max_age_days: int = deps.DEFAULT_MAX_AGE_DAYS,
) -> tuple[int, dict[str, Any]]:
    """Inspect an uploaded APK's third-party SDKs and match Maven libraries against offline OSV."""
    osv_dir = scratch_dir / "osv"
    report_path = scratch_dir / "report.json"
    shutil.rmtree(osv_dir, ignore_errors=True)
    report_path.unlink(missing_ok=True)

    try:
        passthrough_fmt = _detect_apk_or_passthrough(artifact)
        if passthrough_fmt is not None:
            return EXIT_OK, {
                "version": CONTRACT_VERSION,
                "status": "ok",
                "format": passthrough_fmt,
                "android_sdks": None,
            }

        try:
            snapshot_dir, snapshot_meta = deps.resolve_osv_snapshot(
                osv_db_dir, now=now, max_age_days=max_age_days
            )
        except deps._WrapperOutcome as exc:
            raise _SdkOutcome(exc.exit_code, exc.status, exc.reason) from exc

        maven_zip = snapshot_dir / "osv-scalibr" / "Maven" / "all.zip"
        if maven_zip.is_symlink() or not maven_zip.is_file() or maven_zip.stat().st_size <= 0:
            raise _SdkOutcome(EXIT_ERROR, "error", "osv_db_unavailable")

        records, build_meta = _extract_from_apk(artifact)
        coords = _collect_maven_queries(records)
        vulnerable_packages: list[dict[str, Any]] = []
        if coords:
            _write_synthetic_pom(osv_dir, coords)
            vulnerable_packages = _run_osv_maven(
                scratch_dir=scratch_dir,
                osv_dir=osv_dir,
                report_path=report_path,
                snapshot_dir=snapshot_dir,
                osv_bin=osv_bin,
            )

        vuln_names = {str(pkg["name"]) for pkg in vulnerable_packages}
        sdks, sdks_truncated = _serialize_sdks(records, vuln_names)
        payload: dict[str, Any] = {
            "version": CONTRACT_VERSION,
            "status": "ok",
            "format": "apk",
            "android_sdks": {
                "osv_snapshot": snapshot_meta,
                "build_metadata": build_meta.to_dict(),
                "sdks": sdks,
                "sdks_truncated": sdks_truncated,
                "vulnerable_packages": vulnerable_packages,
            },
        }
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise _SdkOutcome(EXIT_REJECTED, "rejected", "output_too_large")
        return EXIT_OK, payload
    except _SdkOutcome as outcome:
        return outcome.to_payload()
    except OSError:
        return _SdkOutcome(EXIT_ERROR, "error", "io_error").to_payload()
    finally:
        shutil.rmtree(osv_dir, ignore_errors=True)
        report_path.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="android_sdks", description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--scratch", type=Path, default=deps.DEFAULT_SCRATCH_DIR)
    parser.add_argument("--osv-bin", type=Path, default=deps.DEFAULT_OSV_BIN)
    parser.add_argument("--osv-db", type=Path, default=deps.DEFAULT_OSV_DB_DIR)
    parser.add_argument("--max-age-days", type=int, default=deps.DEFAULT_MAX_AGE_DAYS)
    args = parser.parse_args(argv)

    exit_code, payload = analyze_android_sdks(
        args.artifact,
        scratch_dir=args.scratch,
        osv_bin=args.osv_bin,
        osv_db_dir=args.osv_db,
        max_age_days=args.max_age_days,
    )
    print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
