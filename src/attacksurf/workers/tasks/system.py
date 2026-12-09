"""Housekeeping tasks."""

from datetime import UTC, datetime
from pathlib import Path

import structlog

from attacksurf.infra.queue import CeleryTaskQueue
from attacksurf.scanners.registry import registry
from attacksurf.services import artifacts, github_webhooks, osv, scan_schedules, vulnintel
from attacksurf.workers import runtime
from attacksurf.workers.app import app
from attacksurf.workers.base import TrackedTask

log = structlog.get_logger(__name__)


@app.task(base=TrackedTask, name="passive.ping")
def ping(*, org_id: str, job_id: str) -> None:
    """Does nothing: proves a worker picks up a job and records its lifecycle."""
    log.info("pong")


@app.task(name="passive.purge_expired_artifacts")
def purge_expired_artifacts() -> None:
    """Beat entry point: delete artifacts past retention and stale staged plaintext (#85).

    System-wide (no tenant, no job row), so it isn't a `TrackedTask`. It runs even with no
    encryption key configured: deleting needs none.
    """
    with runtime.session_factory()() as session:
        purged = artifacts.purge_expired(session, runtime.artifact_store(), now=datetime.now(UTC))
    log.info("artifact purge ran", artifacts=purged)


@app.task(name="passive.enqueue_due_scans")
def enqueue_due_scans() -> None:
    """Beat entry point: start scans whose root is due (#27).

    System-wide like the purge, but each started scan keeps its normal tracked jobs. Errors
    are logged by type only and re-raised with a sanitized message, so broker or driver
    details never reach Celery's result backend.
    """
    try:
        with runtime.session_factory()() as session:
            count = scan_schedules.enqueue_due_scans(
                session,
                CeleryTaskQueue(app),
                now=datetime.now(UTC),
                registry=registry,
                max_starts_per_hour=runtime.settings().scan_max_starts_per_hour,
            )
    except Exception as exc:
        log.error("scan schedule tick failed", error=type(exc).__name__)
        raise RuntimeError("Scan schedule tick failed.") from None
    if count:
        log.info("scheduled scans queued", count=count)


@app.task(name="passive.dispatch_github_rescans")
def dispatch_github_rescans() -> None:
    """Beat entry point for eligible GitHub pushes and interrupted publications."""
    try:
        with runtime.session_factory()() as session:
            github_webhooks.dispatch_due_rescans(
                session,
                CeleryTaskQueue(app),
                now=datetime.now(UTC),
                max_starts_per_hour=runtime.settings().scan_max_starts_per_hour,
            )
    except Exception as exc:
        log.error("GitHub rescan tick failed", error=type(exc).__name__)
        raise RuntimeError("GitHub rescan tick failed.") from None


@app.task(name="passive.vulnintel_sync")
def vulnintel_sync() -> None:
    """Daily beat entry point: sync NVD, CISA KEV, and FIRST EPSS reference stores (#74)."""
    api_key = runtime.settings().nvd_api_key
    client = runtime.vulnintel_http_client()
    try:
        with runtime.session_factory()() as session:
            summary = vulnintel.sync_vuln_intel(
                session,
                client,
                nvd_api_key=api_key.get_secret_value() if api_key is not None else None,
            )
    except Exception as exc:
        log.error("vulnintel sync failed", error=type(exc).__name__)
        raise RuntimeError("Vulnerability intelligence sync failed.") from None
    finally:
        client.close()
    log.info(
        "vulnintel sync finished",
        cves=summary.nvd_cves_upserted,
        ranges=summary.nvd_ranges_upserted,
        kev=summary.kev_updated,
        epss=summary.epss_updated,
    )


@app.task(name="passive.osv_sync")
def osv_sync() -> None:
    """Daily beat entry point: sync offline OSV snapshots to the shared volume (#93, ADR 0018)."""
    root = Path(runtime.settings().osv_db_root)
    client = runtime.osv_http_client()
    try:
        with runtime.session_factory()() as session:
            summary = osv.sync_osv_database(session, client, root=root)
    except Exception as exc:
        log.error("osv sync failed", error=type(exc).__name__)
        raise RuntimeError("OSV database sync failed.") from None
    finally:
        client.close()
    log.info(
        "osv sync finished",
        snapshot_id=summary.snapshot_id,
        sha256=summary.sha256,
        total_bytes=summary.total_bytes,
        ecosystems=len(summary.ecosystems),
    )
