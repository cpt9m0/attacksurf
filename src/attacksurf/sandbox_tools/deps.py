"""Dependency vulnerability wrapper that runs inside the `osv-scanner` sandbox image (#93).

Standard library only (ADR 0017). Validates the read-only OSV snapshot mounted at `/data/osv`
(failing closed if missing, invalid, or older than 7 days per ADR 0018), safely extracts the
untrusted archive into `/scratch/src/tree`, runs `osv-scanner scan source --offline` restricted to
the 8 supported ecosystems, enriches lockfile/manifest provenance (`lockfile` vs `manifest`,
`dev`/`runtime` scope, and `direct`/`transitive` flags), and prints one bounded JSON contract
document to stdout.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from attacksurf.sandbox_tools.extract import ArchiveRejected, Manifest
from attacksurf.sandbox_tools.git_pack import extract_repository

CONTRACT_VERSION = 2
# Written to the scratch dir (never inside the extracted tree) and passed via `--config` so a
# repository-local osv-scanner.toml cannot override ignores/suppression settings.
OSV_TRUSTED_CONFIG_NAME = "osv-scanner-trusted.toml"
OSV_TRUSTED_CONFIG = "# Trusted empty osv-scanner configuration (attacksurf).\n"
MAX_PACKAGES = 1000
MAX_ADVISORIES_PER_PACKAGE = 100
MAX_FIXED_VERSIONS = 20
MAX_ALIASES = 32
MAX_SOURCES = 200
MAX_FRAMEWORKS = 20
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_METADATA_FILE_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_META_BYTES = 64 * 1024
MAX_PATH_CHARS = 512
MAX_SKIPPED_PATH_CHARS = 256
MAX_SKIPPED_SAMPLE = 50
MAX_SUMMARY_CHARS = 240
MAX_CVSS_SCORE = 10.0

DEFAULT_MAX_AGE_DAYS = 7
DEFAULT_SCRATCH_DIR = Path("/scratch")
DEFAULT_OSV_BIN = Path("/usr/local/bin/osv-scanner")
DEFAULT_OSV_DB_DIR = Path("/data/osv")
_SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"

EXIT_OK = 0
EXIT_REJECTED = 3
EXIT_ERROR = 4

SUPPORTED_ECOSYSTEMS = frozenset(
    {"PyPI", "npm", "Go", "Maven", "crates.io", "RubyGems", "Packagist", "NuGet"}
)

# Exact OSV-Scalibr filesystem extractor plugins for the 8 supported ecosystems (#93).
# Restricting plugins stops osv-scanner from failing offline on unsupported ecosystems (e.g. Pub).
OSV_PLUGINS: tuple[str, ...] = (
    "python/uvlock",
    "python/poetrylock",
    "python/pipfilelock",
    "python/pdmlock",
    "python/pylock",
    "python/requirements",
    "javascript/packagelockjson",
    "javascript/yarnlock",
    "javascript/pnpmlock",
    "javascript/bunlock",
    "go/gomod",
    "java/gradlelockfile",
    "java/gradleverificationmetadataxml",
    "java/pomxml",
    "rust/cargolock",
    "ruby/gemfilelock",
    "php/composerlock",
    "dotnet/packageslockjson",
    "dotnet/depsjson",
    "dotnet/packagesconfig",
)

_LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "uv.lock",
        "poetry.lock",
        "pipfile.lock",
        "pdm.lock",
        "pylock.toml",
        "go.mod",
        "cargo.lock",
        "gemfile.lock",
        "gems.locked",
        "composer.lock",
        "packages.lock.json",
        "gradle.lockfile",
        "buildscript-gradle.lockfile",
        "verification-metadata.xml",
    }
)
_PYPI_LOCKFILES = frozenset({"uv.lock", "poetry.lock", "pipfile.lock", "pdm.lock", "pylock.toml"})
_NUGET_LOCKFILES = frozenset({"packages.lock.json"})
_DEV_GROUP_NAMES = frozenset({"dev", "development", "test", "testing", "dev-dependencies"})
_DEV_AWARE_FILES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "composer.lock",
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
    }
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_MIN_REQUIRE_TOKENS = 2

_FRAMEWORK_PACKAGES: dict[tuple[str, str], str] = {
    ("PyPI", "flask"): "Flask",
    ("PyPI", "django"): "Django",
    ("PyPI", "fastapi"): "FastAPI",
    ("PyPI", "starlette"): "Starlette",
    ("PyPI", "tornado"): "Tornado",
    ("PyPI", "aiohttp"): "aiohttp",
    ("PyPI", "celery"): "Celery",
    ("PyPI", "sqlalchemy"): "SQLAlchemy",
    ("npm", "react"): "React",
    ("npm", "next"): "Next.js",
    ("npm", "vue"): "Vue",
    ("npm", "nuxt"): "Nuxt",
    ("npm", "express"): "Express",
    ("npm", "fastify"): "Fastify",
    ("npm", "@nestjs/core"): "NestJS",
    ("npm", "@angular/core"): "Angular",
    ("npm", "svelte"): "Svelte",
    ("npm", "hono"): "Hono",
    ("npm", "koa"): "Koa",
    ("Go", "github.com/gin-gonic/gin"): "Gin",
    ("Go", "github.com/labstack/echo"): "Echo",
    ("Go", "github.com/gofiber/fiber"): "Fiber",
    ("Go", "github.com/go-chi/chi"): "Chi",
    ("Go", "google.golang.org/grpc"): "gRPC",
    ("Go", "gorm.io/gorm"): "GORM",
    ("crates.io", "actix-web"): "Actix Web",
    ("crates.io", "axum"): "Axum",
    ("crates.io", "rocket"): "Rocket",
    ("crates.io", "tokio"): "Tokio",
    ("crates.io", "warp"): "Warp",
    ("crates.io", "tonic"): "Tonic",
    ("RubyGems", "rails"): "Rails",
    ("RubyGems", "sinatra"): "Sinatra",
    ("RubyGems", "sidekiq"): "Sidekiq",
    ("Packagist", "laravel/framework"): "Laravel",
    ("Packagist", "symfony/framework-bundle"): "Symfony",
    ("Packagist", "slim/slim"): "Slim",
    ("Maven", "org.springframework.boot:spring-boot-starter-web"): "Spring Boot",
    ("Maven", "org.springframework.boot:spring-boot-starter"): "Spring Boot",
    ("Maven", "io.quarkus:quarkus-core"): "Quarkus",
    ("Maven", "io.micronaut:micronaut-core"): "Micronaut",
    ("NuGet", "microsoft.aspnetcore.app"): "ASP.NET Core",
    ("NuGet", "microsoft.entityframeworkcore"): "Entity Framework Core",
}


class _WrapperOutcome(Exception):
    """Control-flow exception mapping wrapper failures to `(exit_code, status, reason)`."""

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


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 1] + "…"


def _parse_iso_utc(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(UTC)


def _read_snapshot_metadata(snapshot_dir: Path) -> tuple[str, datetime, str, dict[str, Any]]:
    meta_path = snapshot_dir / "snapshot.json"
    try:
        if meta_path.is_symlink() or not meta_path.is_file():
            raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable")
        if meta_path.stat().st_size > MAX_SNAPSHOT_META_BYTES:
            raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except _WrapperOutcome:
        raise
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable") from exc

    if not isinstance(meta, dict) or meta.get("version") != 1:
        raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable")
    snapshot_id = meta.get("snapshot_id")
    sha256 = meta.get("sha256")
    synced_at = _parse_iso_utc(meta.get("synced_at"))
    ecosystems = meta.get("ecosystems")
    valid = (
        isinstance(snapshot_id, str)
        and _SNAPSHOT_ID_RE.fullmatch(snapshot_id) is not None
        and isinstance(sha256, str)
        and _SHA256_RE.fullmatch(sha256) is not None
        and synced_at is not None
        and isinstance(ecosystems, dict)
        and bool(ecosystems)
    )
    if not valid or synced_at is None or not isinstance(ecosystems, dict):
        raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable")
    return str(snapshot_id), synced_at, str(sha256), ecosystems


def _verify_ecosystem_archives(snapshot_dir: Path, ecosystems: Mapping[str, Any]) -> None:
    scalibr_dir = snapshot_dir / "osv-scalibr"
    for eco in ecosystems:
        if not isinstance(eco, str) or eco not in SUPPORTED_ECOSYSTEMS:
            raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable")
        zip_path = scalibr_dir / eco / "all.zip"
        try:
            if zip_path.is_symlink() or not zip_path.is_file() or zip_path.stat().st_size <= 0:
                raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable")
        except OSError as exc:
            raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable") from exc


def resolve_osv_snapshot(
    osv_db_dir: Path,
    *,
    now: datetime | None = None,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
) -> tuple[Path, dict[str, str]]:
    """Resolve and validate `/data/osv/current`, enforcing freshness (ADR 0018)."""
    try:
        db_root = osv_db_dir.resolve(strict=True)
        snapshot_dir = (osv_db_dir / "current").resolve(strict=True)
    except OSError as exc:
        raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable") from exc

    if snapshot_dir != db_root and db_root not in snapshot_dir.parents:
        raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_unavailable")

    snapshot_id, synced_at, sha256, ecosystems = _read_snapshot_metadata(snapshot_dir)
    _verify_ecosystem_archives(snapshot_dir, ecosystems)

    current_time = (now or datetime.now(UTC)).astimezone(UTC)
    if current_time - synced_at > timedelta(days=max_age_days):
        raise _WrapperOutcome(EXIT_ERROR, "error", "osv_db_stale")

    return snapshot_dir, {
        "snapshot_id": snapshot_id,
        "synced_at": synced_at.isoformat(),
        "sha256": sha256,
    }


def _relative_tree_path(raw_file: str, tree_dir: Path) -> str:
    tree_prefix = str(tree_dir).rstrip("/") + "/"
    if raw_file.startswith(tree_prefix):
        return raw_file[len(tree_prefix) :]
    resolved_prefix = str(tree_dir.resolve()).rstrip("/") + "/"
    if raw_file.startswith(resolved_prefix):
        return raw_file[len(resolved_prefix) :]
    stripped = raw_file.removeprefix("./")
    if stripped.startswith("tree/"):
        return stripped[len("tree/") :]
    return stripped


def classify_source_kind(rel_path: str, tree_dir: Path) -> str:
    """Classify a dependency file as `lockfile` or `manifest` (checking sibling lockfiles)."""
    filename = Path(rel_path).name.lower()
    if filename in _LOCKFILE_NAMES or filename.endswith(".deps.json"):
        return "lockfile"
    parent_dir = tree_dir / Path(rel_path).parent
    siblings = _sibling_filenames(parent_dir)
    if filename.endswith(".txt") and "requirements" in filename:
        return "lockfile" if siblings & _PYPI_LOCKFILES else "manifest"
    if filename == "packages.config":
        return "lockfile" if siblings & _NUGET_LOCKFILES else "manifest"
    return "manifest"


def _sibling_filenames(directory: Path) -> set[str]:
    try:
        return {entry.name.lower() for entry in directory.iterdir() if entry.is_file()}
    except OSError:
        return set()


def _safe_read_text(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > MAX_METADATA_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _root_npm_direct_deps(root_pkg: object) -> tuple[set[str], set[str]]:
    direct_runtime: set[str] = set()
    direct_dev: set[str] = set()
    if not isinstance(root_pkg, dict):
        return direct_runtime, direct_dev
    for field in ("dependencies", "optionalDependencies", "peerDependencies"):
        deps = root_pkg.get(field)
        if isinstance(deps, dict):
            direct_runtime.update(str(k).lower() for k in deps)
    dev_deps = root_pkg.get("devDependencies")
    if isinstance(dev_deps, dict):
        direct_dev.update(str(k).lower() for k in dev_deps)
    return direct_runtime, direct_dev


def _package_lock_meta(
    source_path: Path,
) -> dict[str, tuple[str | None, bool | None]]:
    """Extract `(scope, direct)` per package name from npm `package-lock.json`."""
    data = _safe_read_json_dict(source_path)
    packages = data.get("packages") if data is not None else None
    if not isinstance(packages, dict):
        return {}
    direct_runtime, direct_dev = _root_npm_direct_deps(packages.get(""))
    direct_all = direct_runtime | direct_dev

    result: dict[str, tuple[str | None, bool | None]] = {}
    for key, info in packages.items():
        if not isinstance(key, str) or "node_modules/" not in key or not isinstance(info, dict):
            continue
        pkg_name = key.rsplit("node_modules/", 1)[-1].lower()
        is_direct = pkg_name in direct_all if direct_all else None
        is_dev = info.get("dev") is True or (
            pkg_name in direct_dev and pkg_name not in direct_runtime
        )
        scope = "dev" if is_dev else "runtime"
        prev = result.get(pkg_name)
        if prev is None:
            result[pkg_name] = (scope, is_direct)
        else:
            prev_scope, prev_direct = prev
            merged_scope = "runtime" if ("runtime" in (prev_scope, scope)) else "dev"
            merged_direct = True if (prev_direct is True or is_direct is True) else is_direct
            result[pkg_name] = (merged_scope, merged_direct)
    return result


def _safe_read_json_dict(path: Path) -> dict[str, Any] | None:
    text = _safe_read_text(path)
    if text is None:
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _gomod_meta(source_path: Path) -> dict[str, tuple[str | None, bool | None]]:
    text = _safe_read_text(source_path)
    if text is None:
        return {}
    result: dict[str, tuple[str | None, bool | None]] = {}
    in_block = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        body = line
        if body.startswith("require "):
            body = body[len("require ") :].strip()
        elif not in_block:
            continue
        code_part, _, comment = body.partition("//")
        tokens = code_part.split()
        if len(tokens) < _MIN_REQUIRE_TOKENS:
            continue
        mod_path = tokens[0].strip('"').lower()
        indirect = "indirect" in comment.lower()
        prev = result.get(mod_path)
        is_direct = not indirect
        if prev is None or is_direct:
            result[mod_path] = (None, is_direct)
    return result


def _nuget_lock_meta(source_path: Path) -> dict[str, tuple[str | None, bool | None]]:
    text = _safe_read_text(source_path)
    if text is None:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    deps = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(deps, dict):
        return {}
    result: dict[str, tuple[str | None, bool | None]] = {}
    for tfm_deps in deps.values():
        if not isinstance(tfm_deps, dict):
            continue
        for name, info in tfm_deps.items():
            if not isinstance(name, str) or not isinstance(info, dict):
                continue
            dep_type = str(info.get("type", "")).lower()
            is_direct = (
                True if dep_type == "direct" else (False if dep_type == "transitive" else None)
            )
            key = name.lower()
            prev = result.get(key)
            if prev is None or is_direct is True:
                result[key] = (None, is_direct)
    return result


def _gemfile_lock_meta(source_path: Path) -> dict[str, tuple[str | None, bool | None]]:
    text = _safe_read_text(source_path)
    if text is None:
        return {}
    direct: set[str] = set()
    all_gems: set[str] = set()
    section = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            section = ""
            continue
        if not raw_line.startswith(" "):
            section = stripped
            continue
        if section == "DEPENDENCIES":
            name = stripped.split()[0].rstrip("!").lower()
            if name:
                direct.add(name)
        elif section == "GEM" and raw_line.startswith("    ") and not raw_line.startswith("      "):
            name = stripped.split()[0].lower()
            if name:
                all_gems.add(name)
    return {gem: (None, gem in direct) for gem in all_gems | direct}


def _composer_direct_names(manifest_path: Path) -> set[str] | None:
    manifest = _safe_read_json_dict(manifest_path)
    if manifest is None:
        return None
    names: set[str] = set()
    for field in ("require", "require-dev"):
        section = manifest.get(field)
        if isinstance(section, dict):
            names.update(str(k).lower() for k in section)
    return names


def _composer_lock_meta(source_path: Path) -> dict[str, tuple[str | None, bool | None]]:
    data = _safe_read_json_dict(source_path)
    if data is None:
        return {}
    direct_names = _composer_direct_names(source_path.parent / "composer.json")

    result: dict[str, tuple[str | None, bool | None]] = {}
    for field, scope in (("packages", "runtime"), ("packages-dev", "dev")):
        entries = data.get(field)
        if not isinstance(entries, list):
            continue
        for item in entries:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            key = item["name"].lower()
            is_direct = (key in direct_names) if direct_names is not None else None
            if key not in result or scope == "runtime":
                result[key] = (scope, is_direct)
    return result


def _cargo_lock_meta(source_path: Path) -> dict[str, tuple[str | None, bool | None]]:
    manifest_text = _safe_read_text(source_path.parent / "Cargo.toml")
    if manifest_text is None:
        return {}
    try:
        manifest = tomllib.loads(manifest_text)
    except tomllib.TOMLDecodeError:
        return {}
    runtime_direct = {k.lower() for k in (manifest.get("dependencies") or {})}
    dev_direct = {
        k.lower()
        for field in ("dev-dependencies", "build-dependencies")
        for k in (manifest.get(field) or {})
    }
    direct_all = runtime_direct | dev_direct
    if not direct_all:
        return {}

    lock_text = _safe_read_text(source_path)
    all_crates: set[str] = set(direct_all)
    if lock_text is not None:
        try:
            lock_data = tomllib.loads(lock_text)
        except tomllib.TOMLDecodeError:
            lock_data = {}
        for pkg in lock_data.get("package") or []:
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                all_crates.add(pkg["name"].lower())

    result: dict[str, tuple[str | None, bool | None]] = {}
    for crate in all_crates:
        if crate in runtime_direct:
            result[crate] = ("runtime", True)
        elif crate in dev_direct:
            result[crate] = ("dev", True)
        else:
            result[crate] = (None, False)
    return result


def _add_pep508_names(specs: object, target: set[str]) -> None:
    if not isinstance(specs, list):
        return
    for spec in specs:
        if isinstance(spec, str) and (match := _PEP508_NAME_RE.match(spec)):
            target.add(_norm_pypi(match.group(1)))


def _add_grouped_specs(groups: object, runtime_set: set[str], dev_set: set[str]) -> None:
    if not isinstance(groups, dict):
        return
    for group, specs in groups.items():
        target = dev_set if str(group).lower() in _DEV_GROUP_NAMES else runtime_set
        _add_pep508_names(specs, target)


def _add_poetry_deps(poetry: object, runtime_set: set[str], dev_set: set[str]) -> None:
    if not isinstance(poetry, dict):
        return
    for key in poetry.get("dependencies") or {}:
        if str(key).lower() != "python":
            runtime_set.add(_norm_pypi(str(key)))
    for key in poetry.get("dev-dependencies") or {}:
        dev_set.add(_norm_pypi(str(key)))
    groups = poetry.get("group")
    if isinstance(groups, dict):
        for group, info in groups.items():
            if not isinstance(info, dict):
                continue
            target = dev_set if str(group).lower() in _DEV_GROUP_NAMES else runtime_set
            for key in info.get("dependencies") or {}:
                target.add(_norm_pypi(str(key)))


def _pyproject_direct_meta(source_path: Path) -> dict[str, tuple[str | None, bool | None]]:
    manifest_text = _safe_read_text(source_path.parent / "pyproject.toml")
    if manifest_text is None:
        return {}
    try:
        data = tomllib.loads(manifest_text)
    except tomllib.TOMLDecodeError:
        return {}

    runtime_direct: set[str] = set()
    dev_direct: set[str] = set()
    project = data.get("project")
    if isinstance(project, dict):
        _add_pep508_names(project.get("dependencies"), runtime_direct)
        _add_grouped_specs(project.get("optional-dependencies"), runtime_direct, dev_direct)
    _add_grouped_specs(data.get("dependency-groups"), runtime_direct, dev_direct)
    tool = data.get("tool")
    if isinstance(tool, dict):
        _add_poetry_deps(tool.get("poetry"), runtime_direct, dev_direct)

    result: dict[str, tuple[str | None, bool | None]] = {}
    for name in dev_direct:
        result[name] = ("dev", True)
    for name in runtime_direct:
        result[name] = ("runtime", True)
    return result


def _pom_xml_meta(source_path: Path) -> dict[str, tuple[str | None, bool | None]]:
    text = _safe_read_text(source_path)
    if text is None or "<!doctype" in text.lower() or "<!entity" in text.lower():
        return {}
    try:
        # Runs inside the isolated sandbox; DOCTYPE/ENTITY declarations are rejected above.
        root = ET.fromstring(text)  # noqa: S314 (stdlib-only sandbox; DTD/entity rejected above)
    except ET.ParseError:
        return {}
    result: dict[str, tuple[str | None, bool | None]] = {}
    for elem in root.iter():
        if not elem.tag.endswith("dependency"):
            continue
        group_id = ""
        artifact_id = ""
        scope_text = ""
        for child in elem:
            tag = child.tag.rsplit("}", 1)[-1]
            val = (child.text or "").strip()
            if tag == "groupId":
                group_id = val
            elif tag == "artifactId":
                artifact_id = val
            elif tag == "scope":
                scope_text = val.lower()
        if group_id and artifact_id:
            key = f"{group_id}:{artifact_id}".lower()
            scope = "dev" if scope_text in {"test", "provided"} else "runtime"
            result[key] = (scope, True)
    return result


def _pipfile_lock_meta(source_path: Path) -> dict[str, tuple[str | None, bool | None]]:
    text = _safe_read_text(source_path)
    if text is None:
        return {}
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    result: dict[str, tuple[str | None, bool | None]] = {}
    for section, scope in (("develop", "dev"), ("default", "runtime")):
        entries = data.get(section)
        if isinstance(entries, dict):
            for name in entries:
                result[_norm_pypi(str(name))] = (scope, None)
    return result


_SOURCE_META_PARSERS: dict[str, tuple[Any, bool]] = {
    "package-lock.json": (_package_lock_meta, True),
    "npm-shrinkwrap.json": (_package_lock_meta, True),
    "go.mod": (_gomod_meta, True),
    "packages.lock.json": (_nuget_lock_meta, True),
    "gemfile.lock": (_gemfile_lock_meta, True),
    "gems.locked": (_gemfile_lock_meta, True),
    "composer.lock": (_composer_lock_meta, False),
    "cargo.lock": (_cargo_lock_meta, True),
    "uv.lock": (_pyproject_direct_meta, True),
    "poetry.lock": (_pyproject_direct_meta, True),
    "pdm.lock": (_pyproject_direct_meta, True),
    "pipfile.lock": (_pipfile_lock_meta, False),
    "pom.xml": (_pom_xml_meta, False),
}


def _build_source_meta(
    rel_path: str, tree_dir: Path
) -> tuple[dict[str, tuple[str | None, bool | None]], bool]:
    """Return `(pkg_key -> (scope, direct), has_direct_index)` for one source file."""
    source_path = tree_dir / rel_path
    entry = _SOURCE_META_PARSERS.get(source_path.name.lower())
    if entry is None:
        return {}, False
    parser_fn, supports_direct_index = entry
    meta: dict[str, tuple[str | None, bool | None]] = parser_fn(source_path)
    return meta, bool(meta) if supports_direct_index else False


def _resolve_scope_and_direct(
    *,
    ecosystem: str,
    pkg_name: str,
    rel_path: str,
    source_kind: str,
    dep_groups: Sequence[str],
    source_meta: Mapping[str, tuple[str | None, bool | None]],
    has_direct_index: bool,
) -> tuple[str, bool | None]:
    filename = Path(rel_path).name.lower()
    key = _norm_pypi(pkg_name) if ecosystem == "PyPI" else pkg_name.lower()
    meta_scope, meta_direct = source_meta.get(key, (None, None))

    lowered_groups = {g.strip().lower() for g in dep_groups if isinstance(g, str)}
    if meta_scope == "runtime":
        # A sibling manifest positively classified this package as a runtime dependency; a
        # development group elsewhere must not downgrade it.
        scope = "runtime"
    elif lowered_groups and lowered_groups <= _DEV_GROUP_NAMES:
        scope = "dev"
    elif lowered_groups & _DEV_GROUP_NAMES:
        # Mixed development + runtime/unknown groups: this occurrence alone cannot prove that
        # every source treats the package as development-only.
        scope = "unknown"
    elif meta_scope is not None:
        scope = meta_scope
    elif filename in _DEV_AWARE_FILES:
        scope = "runtime"
    else:
        scope = "unknown"

    if meta_direct is not None:
        direct: bool | None = meta_direct
    elif has_direct_index and filename in {"uv.lock", "poetry.lock", "pdm.lock", "cargo.lock"}:
        # Sibling manifest parsed cleanly; packages absent from direct list are transitive.
        direct = False
    elif source_kind == "manifest":
        direct = True
    else:
        direct = None

    return scope, direct


def _affected_matches_package(entry: Mapping[str, Any], *, ecosystem: str, target_key: str) -> bool:
    pkg = entry.get("package")
    if not isinstance(pkg, Mapping):
        return True
    eco = str(pkg.get("ecosystem", ""))
    name = str(pkg.get("name", ""))
    if eco and eco != ecosystem:
        return False
    if not name:
        return True
    entry_key = _norm_pypi(name) if ecosystem == "PyPI" else name.lower()
    return entry_key == target_key


def _extract_fixed_versions(vuln: Mapping[str, Any], *, ecosystem: str, pkg_name: str) -> list[str]:
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return []
    target_key = _norm_pypi(pkg_name) if ecosystem == "PyPI" else pkg_name.lower()
    fixed: list[str] = []
    seen: set[str] = set()
    for entry in affected:
        if not isinstance(entry, Mapping) or not _affected_matches_package(
            entry, ecosystem=ecosystem, target_key=target_key
        ):
            continue
        for rng in entry.get("ranges") or []:
            if not isinstance(rng, Mapping):
                continue
            for ev in rng.get("events") or []:
                val = ev.get("fixed") if isinstance(ev, Mapping) else None
                if isinstance(val, str) and val.strip():
                    cleaned = val.strip()[:128]
                    if cleaned not in seen:
                        seen.add(cleaned)
                        fixed.append(cleaned)
                        if len(fixed) >= MAX_FIXED_VERSIONS:
                            return fixed
    return fixed


def _extract_cvss_vector(vuln: Mapping[str, Any]) -> str | None:
    severities = vuln.get("severity")
    if not isinstance(severities, list):
        return None
    fallback: str | None = None
    for item in severities:
        if not isinstance(item, Mapping):
            continue
        stype = str(item.get("type", "")).upper()
        score = item.get("score")
        if not isinstance(score, str) or not score.strip():
            continue
        cleaned = score.strip()[:160]
        if stype == "CVSS_V4":
            return cleaned
        if stype == "CVSS_V3" and fallback is None:
            fallback = cleaned
    return fallback


def _group_score_map(groups: object) -> dict[str, float]:
    scores: dict[str, float] = {}
    if not isinstance(groups, list):
        return scores
    for grp in groups:
        if not isinstance(grp, Mapping):
            continue
        raw = grp.get("max_severity")
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            score = float(raw.strip())
        except ValueError:
            continue
        if not 0.0 <= score <= MAX_CVSS_SCORE:
            continue
        ids = grp.get("ids")
        if isinstance(ids, list):
            for adv_id in ids:
                if isinstance(adv_id, str) and adv_id:
                    scores[adv_id] = max(scores.get(adv_id, 0.0), score)
    return scores


def _parse_advisories(
    pkg_entry: Mapping[str, Any], *, ecosystem: str, pkg_name: str
) -> list[dict[str, Any]]:
    raw_vulns = pkg_entry.get("vulnerabilities")
    if not isinstance(raw_vulns, list):
        return []
    scores_by_id = _group_score_map(pkg_entry.get("groups"))
    advisories: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for vuln in raw_vulns:
        if not isinstance(vuln, Mapping):
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        adv_id = vuln.get("id")
        if not isinstance(adv_id, str) or not adv_id.strip():
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        adv_id = adv_id.strip()[:128]
        if adv_id in seen_ids:
            continue
        seen_ids.add(adv_id)

        raw_aliases = vuln.get("aliases")
        aliases: list[str] = []
        if isinstance(raw_aliases, list):
            for alias in raw_aliases:
                if isinstance(alias, str) and alias.strip():
                    cleaned = alias.strip()[:64]
                    if cleaned not in aliases:
                        aliases.append(cleaned)
                        if len(aliases) >= MAX_ALIASES:
                            break
        if _CVE_RE.fullmatch(adv_id.upper()) and adv_id.upper() not in aliases:
            aliases.insert(0, adv_id.upper())

        summary_raw = vuln.get("summary") or ""
        summary = (
            _truncate(" ".join(str(summary_raw).split()), MAX_SUMMARY_CHARS)
            if isinstance(summary_raw, str)
            else ""
        )
        advisories.append(
            {
                "id": adv_id,
                "aliases": aliases[:MAX_ALIASES],
                "fixed_versions": _extract_fixed_versions(
                    vuln, ecosystem=ecosystem, pkg_name=pkg_name
                ),
                "cvss_score": scores_by_id.get(adv_id),
                "cvss_vector": _extract_cvss_vector(vuln),
                "summary": summary,
            }
        )
    if len(advisories) > MAX_ADVISORIES_PER_PACKAGE:
        # Dropping advisories would understate severity/KEV and poison the vuln-set digest, so
        # an overflowing package makes the whole scan incomplete; reject it like the cap on
        # the number of packages.
        raise _WrapperOutcome(EXIT_REJECTED, "rejected", "too_many_findings")
    return advisories


def _extract_package_record(
    pkg_entry: object,
    *,
    rel_path: str,
    bounded_path: str,
    source_kind: str,
    source_meta: Mapping[str, tuple[str | None, bool | None]],
    has_direct_index: bool,
) -> dict[str, Any] | None:
    if not isinstance(pkg_entry, Mapping):
        raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
    pkg_info = pkg_entry.get("package")
    if not isinstance(pkg_info, Mapping):
        raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
    ecosystem = pkg_info.get("ecosystem")
    name = pkg_info.get("name")
    version = pkg_info.get("version")
    if (
        not isinstance(ecosystem, str)
        or ecosystem not in SUPPORTED_ECOSYSTEMS
        or not isinstance(name, str)
        or not name.strip()
        or not isinstance(version, str)
        or not version.strip()
    ):
        return None
    advisories = _parse_advisories(pkg_entry, ecosystem=ecosystem, pkg_name=name.strip())
    if not advisories:
        return None
    dep_groups_raw = pkg_entry.get("dependency_groups")
    dep_groups = dep_groups_raw if isinstance(dep_groups_raw, list) else []
    scope, direct = _resolve_scope_and_direct(
        ecosystem=ecosystem,
        pkg_name=name.strip(),
        rel_path=rel_path,
        source_kind=source_kind,
        dep_groups=dep_groups,
        source_meta=source_meta,
        has_direct_index=has_direct_index,
    )
    return {
        "ecosystem": ecosystem,
        "name": name.strip()[:256],
        "version": version.strip()[:128],
        "source_path": bounded_path,
        "source_kind": source_kind,
        "scope": scope,
        "direct": direct,
        "advisories": advisories,
    }


def _load_report_results(report_path: Path) -> list[Any]:
    if not report_path.exists():
        return []
    size = report_path.stat().st_size
    if size > MAX_REPORT_BYTES:
        raise _WrapperOutcome(EXIT_REJECTED, "rejected", "output_too_large")
    if size == 0:
        return []
    try:
        parsed = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report") from exc
    if not isinstance(parsed, dict):
        raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
    results = parsed.get("results")
    if results is None:
        return []
    if not isinstance(results, list):
        raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
    return results


def _match_framework(ecosystem: object, name: object) -> str | None:
    if not isinstance(ecosystem, str) or not isinstance(name, str):
        return None
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        return None
    raw = name.strip()
    if not raw:
        return None
    key = _norm_pypi(raw) if ecosystem == "PyPI" else raw.lower()
    matched = _FRAMEWORK_PACKAGES.get((ecosystem, key))
    if matched is not None:
        return matched
    if ecosystem == "Go":
        # Strip major version suffixes such as `/v2`, `/v4`, `/v5`.
        base = re.sub(r"/v\d+$", "", key)
        return _FRAMEWORK_PACKAGES.get((ecosystem, base))
    return None


def _parse_report(
    report_path: Path, tree_dir: Path
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Read and normalize osv-scanner JSON output into `(sources, packages, frameworks)`."""
    results = _load_report_results(report_path)
    sources: list[dict[str, Any]] = []
    seen_sources: set[tuple[str, str]] = set()
    packages: list[dict[str, Any]] = []
    frameworks: set[str] = set()

    for result_item in results:
        if not isinstance(result_item, Mapping):
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        src_obj = result_item.get("source")
        pkg_items = result_item.get("packages")
        if (
            not isinstance(src_obj, Mapping)
            or not isinstance(src_obj.get("path"), str)
            or not isinstance(pkg_items, list)
        ):
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        rel_path = _relative_tree_path(src_obj["path"], tree_dir)
        bounded_path = _truncate(rel_path, MAX_PATH_CHARS)
        source_kind = classify_source_kind(rel_path, tree_dir)
        source_meta, has_direct_index = _build_source_meta(rel_path, tree_dir)

        # Coverage is reported per source regardless of whether any package in it is vulnerable,
        # so a clean repository still records the sources that were actually scanned.
        source_ecosystems = _source_ecosystems(pkg_items)
        for ecosystem in source_ecosystems:
            src_key = (bounded_path, ecosystem)
            if src_key not in seen_sources and len(sources) < MAX_SOURCES:
                seen_sources.add(src_key)
                sources.append({"path": bounded_path, "ecosystem": ecosystem, "kind": source_kind})

        for pkg_entry in pkg_items:
            if isinstance(pkg_entry, Mapping):
                pkg_info = pkg_entry.get("package")
                if isinstance(pkg_info, Mapping):
                    fw = _match_framework(pkg_info.get("ecosystem"), pkg_info.get("name"))
                    if fw is not None:
                        frameworks.add(fw)
            record = _extract_package_record(
                pkg_entry,
                rel_path=rel_path,
                bounded_path=bounded_path,
                source_kind=source_kind,
                source_meta=source_meta,
                has_direct_index=has_direct_index,
            )
            if record is None:
                continue
            packages.append(record)
            if len(packages) > MAX_PACKAGES:
                raise _WrapperOutcome(EXIT_REJECTED, "rejected", "too_many_findings")

    return sources, packages, sorted(frameworks)[:MAX_FRAMEWORKS]


def _source_ecosystems(pkg_items: Sequence[object]) -> list[str]:
    """Return the supported ecosystems present in one source, in report order."""
    ecosystems: list[str] = []
    for pkg_entry in pkg_items:
        if not isinstance(pkg_entry, Mapping):
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        pkg_info = pkg_entry.get("package")
        if not isinstance(pkg_info, Mapping):
            raise _WrapperOutcome(EXIT_ERROR, "error", "invalid_report")
        ecosystem = pkg_info.get("ecosystem")
        if (
            isinstance(ecosystem, str)
            and ecosystem in SUPPORTED_ECOSYSTEMS
            and ecosystem not in ecosystems
        ):
            ecosystems.append(ecosystem)
    return ecosystems


def _extraction_summary(manifest: Manifest) -> dict[str, Any]:
    shown = manifest.skipped[:MAX_SKIPPED_SAMPLE]
    return {
        "format": manifest.format,
        "files": len(manifest.files),
        "total_bytes": manifest.total_bytes,
        "skipped": len(manifest.skipped),
        "skipped_sample": [
            {
                "path": _truncate(entry.path, MAX_SKIPPED_PATH_CHARS),
                "reason": entry.reason,
            }
            for entry in shown
        ],
    }


def _clean_env(scratch_dir: Path, snapshot_dir: Path) -> dict[str, str]:
    scratch = str(scratch_dir)
    return {
        "PATH": _SAFE_PATH,
        "HOME": scratch,
        "TMPDIR": scratch,
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(snapshot_dir),
    }


def _run_osv_scanner(
    *,
    scratch_dir: Path,
    tree_dir: Path,
    report_path: Path,
    snapshot_dir: Path,
    osv_bin: Path,
) -> None:
    # The extracted tree is untrusted: a repository-local `osv-scanner.toml` could set
    # `ignore = true` overrides and silently suppress every finding. `--config` points at a
    # trusted empty config outside the tree, which overrides repository-local configuration.
    config_path = scratch_dir / OSV_TRUSTED_CONFIG_NAME
    try:
        config_path.write_text(OSV_TRUSTED_CONFIG, encoding="utf-8")
        config_path.chmod(0o644)
    except OSError as exc:
        raise _WrapperOutcome(EXIT_ERROR, "error", "io_error") from exc
    cmd = [
        str(osv_bin),
        "scan",
        "source",
        "--offline",
        "--no-resolve",
        "--no-call-analysis=all",
        "--recursive",
        "--no-ignore",
        "--allow-no-lockfiles",
        "--config",
        str(config_path),
        "--x-no-default-plugins",
        "--x-plugins",
        ",".join(OSV_PLUGINS),
        "--format",
        "json",
        "--output-file",
        str(report_path),
        str(tree_dir),
    ]
    try:
        completed = subprocess.run(  # noqa: S603 (fixed osv-scanner invocation, scrubbed env)
            cmd,
            cwd=str(scratch_dir),
            env=_clean_env(scratch_dir, snapshot_dir),
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise _WrapperOutcome(EXIT_ERROR, "error", "tool_failed") from exc
    # osv-scanner exits 0 when clean and 1 when vulnerabilities exist; anything else is an error.
    if completed.returncode not in {0, 1}:
        raise _WrapperOutcome(EXIT_ERROR, "error", "tool_failed")


def scan_archive(
    artifact: Path,
    *,
    scratch_dir: Path = DEFAULT_SCRATCH_DIR,
    osv_bin: Path = DEFAULT_OSV_BIN,
    osv_db_dir: Path = DEFAULT_OSV_DB_DIR,
    now: datetime | None = None,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
) -> tuple[int, dict[str, Any]]:
    """Validate OSV DB, extract `artifact`, run osv-scanner, return `(exit_code, payload)`."""
    src_dir = scratch_dir / "src"
    tree_dir = src_dir / "tree"
    report_path = scratch_dir / "report.json"

    shutil.rmtree(src_dir, ignore_errors=True)
    report_path.unlink(missing_ok=True)

    try:
        snapshot_dir, snapshot_meta = resolve_osv_snapshot(
            osv_db_dir, now=now, max_age_days=max_age_days
        )
        src_dir.mkdir(parents=True, exist_ok=True)
        try:
            manifest, _ = extract_repository(artifact, tree_dir)
        except ArchiveRejected as rejected:
            raise _WrapperOutcome(EXIT_REJECTED, "rejected", rejected.reason) from rejected
        except OSError as exc:
            raise _WrapperOutcome(EXIT_ERROR, "error", "io_error") from exc

        _run_osv_scanner(
            scratch_dir=scratch_dir,
            tree_dir=tree_dir,
            report_path=report_path,
            snapshot_dir=snapshot_dir,
            osv_bin=osv_bin,
        )
        sources, packages, frameworks = _parse_report(report_path, tree_dir)
        payload: dict[str, Any] = {
            "version": CONTRACT_VERSION,
            "status": "ok",
            "osv_snapshot": snapshot_meta,
            "extraction": _extraction_summary(manifest),
            "sources": sources,
            "packages": packages,
            "frameworks": frameworks,
        }
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise _WrapperOutcome(EXIT_REJECTED, "rejected", "output_too_large")
        return EXIT_OK, payload
    except _WrapperOutcome as outcome:
        return outcome.to_payload()
    finally:
        shutil.rmtree(src_dir, ignore_errors=True)
        report_path.unlink(missing_ok=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="deps", description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--scratch", type=Path, default=DEFAULT_SCRATCH_DIR)
    parser.add_argument("--osv-bin", type=Path, default=DEFAULT_OSV_BIN)
    parser.add_argument("--osv-db", type=Path, default=DEFAULT_OSV_DB_DIR)
    parser.add_argument("--max-age-days", type=int, default=DEFAULT_MAX_AGE_DAYS)
    args = parser.parse_args(argv)

    exit_code, payload = scan_archive(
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
