"""Celery entrypoint: `celery -A attacksurf.workers.app worker -Q passive`."""

import logging
from pathlib import Path
from typing import Any

from celery import Celery
from celery.signals import beat_init, setup_logging, worker_init, worker_process_init

from attacksurf.infra.logging import configure_logging
from attacksurf.infra.queue import celery_config
from attacksurf.infra.sentry import init_sentry
from attacksurf.sandbox_staging import UnsafeStagingRoot, ensure_staging_root
from attacksurf.scanners.binary import android as _binary_android  # noqa: F401
from attacksurf.scanners.binary import android_sdks as _binary_android_sdks  # noqa: F401
from attacksurf.scanners.binary import ios as _binary_ios  # noqa: F401
from attacksurf.scanners.binary import native as _binary_native  # noqa: F401
from attacksurf.scanners.binary import secrets as _binary_secrets  # noqa: F401
from attacksurf.scanners.code import config as _code_config  # noqa: F401
from attacksurf.scanners.code import deps as _code_deps  # noqa: F401
from attacksurf.scanners.code import sast as _code_sast  # noqa: F401
from attacksurf.scanners.code import secrets as _code_secrets  # noqa: F401
from attacksurf.scanners.dns import axfr as _dns_axfr  # noqa: F401
from attacksurf.scanners.dns import caa as _dns_caa  # noqa: F401

# Importing the module registers its plugin; production plugins are listed here explicitly.
from attacksurf.scanners.dns import discovery as _ct_discovery  # noqa: F401
from attacksurf.scanners.dns import dnssec as _dns_dnssec  # noqa: F401
from attacksurf.scanners.dns import email as _dns_email  # noqa: F401
from attacksurf.scanners.dns import mx as _dns_mx  # noqa: F401
from attacksurf.scanners.dns import ns as _dns_ns  # noqa: F401
from attacksurf.scanners.dns import resolve as _dns_resolve  # noqa: F401
from attacksurf.scanners.dns import takeover as _dns_takeover  # noqa: F401
from attacksurf.scanners.dns import takeover_http as _dns_takeover_http  # noqa: F401
from attacksurf.scanners.dns import whois as _dns_whois  # noqa: F401
from attacksurf.scanners.web import components as _web_components  # noqa: F401
from attacksurf.scanners.web import exposures as _web_exposures  # noqa: F401
from attacksurf.scanners.web import headers as _web_headers  # noqa: F401
from attacksurf.scanners.web import probe as _web_probe  # noqa: F401
from attacksurf.scanners.web import tls as _web_tls  # noqa: F401
from attacksurf.scanners.web import wordpress as _web_wordpress  # noqa: F401
from attacksurf.workers import runtime

TASK_MODULES = (
    "attacksurf.workers.tasks.ai",
    "attacksurf.workers.tasks.analysis",
    "attacksurf.workers.tasks.fetch",
    "attacksurf.workers.tasks.notifications",
    "attacksurf.workers.tasks.system",
    "attacksurf.workers.tasks.pipeline",
    "attacksurf.workers.tasks.verification",
)

app = Celery("attacksurf", include=list(TASK_MODULES))
# Read settings on first use, not at import: importing tasks (tests, tooling) must not depend on
# the environment, and tests swap `runtime.settings` for hermetic ones.
app.add_defaults(lambda: celery_config(runtime.settings()))


@setup_logging.connect
def _setup_logging(**_kwargs: Any) -> None:
    # Connecting this signal stops Celery from configuring logging itself.
    configure_logging(runtime.settings())
    # Celery's tracer logs every failure and retry with the raw exception message and
    # traceback, which can carry tokens or scan evidence. TrackedTask logs them sanitized.
    logging.getLogger("celery.app.trace").setLevel(logging.CRITICAL)


@worker_process_init.connect
def _fresh_db_pool(**_kwargs: Any) -> None:
    # A pool inherited from the parent would share sockets between processes.
    runtime.session_factory.cache_clear()
    # The Redis and launcher clients (and their connection pools) must also be created after
    # the fork.
    runtime.scan_cache.cache_clear()
    runtime.target_rate_limiter.cache_clear()
    runtime.sandbox_runner.cache_clear()
    runtime.secret_hasher.cache_clear()


@worker_process_init.connect
def _require_safe_staging_root(**_kwargs: Any) -> None:
    """A worker that can stage artifacts refuses an unsafe staging root (#214).

    Only a worker with `SANDBOX_LAUNCHER_URL` stages plaintext under the root, so the others must
    not create or inspect it at all.
    """
    current = runtime.settings()
    if current.sandbox_launcher_url is None:
        return
    try:
        ensure_staging_root(Path(current.sandbox_artifact_root))
    except UnsafeStagingRoot:
        raise SystemExit("worker: the sandbox staging root is not safe to use") from None


@worker_init.connect
@beat_init.connect
def _init_worker_sentry(**_kwargs: Any) -> None:
    init_sentry(runtime.settings(), enable_celery=True)
