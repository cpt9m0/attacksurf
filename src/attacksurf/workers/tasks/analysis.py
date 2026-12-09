"""Sandboxed analysis task entry points (`analysis` queue). Thin: IDs in, one service call."""

from uuid import UUID

from attacksurf.domain.rules import RULES
from attacksurf.infra.events import dispatcher
from attacksurf.infra.queue import CeleryTaskQueue
from attacksurf.scanners.registry import registry
from attacksurf.services.binary_scans import run_binary_scan
from attacksurf.services.code_scans import run_code_scan
from attacksurf.services.repo_verification import run_repo_verification
from attacksurf.workers import runtime
from attacksurf.workers.app import app
from attacksurf.workers.base import TrackedTask


@app.task(bind=True, base=TrackedTask, name="analysis.binary_static", mark_completed=False)
def binary_static(self: TrackedTask, *, org_id: str, job_id: str) -> None:
    """Analyze one uploaded binary in the sandbox and persist findings/metadata atomically."""
    with runtime.session_factory()() as session:
        run_binary_scan(
            session,
            UUID(org_id),
            UUID(job_id),
            store=runtime.artifact_store(),
            policy=runtime.artifact_policy(),
            registry=registry,
            gate=runtime.scanner_gate(),
            events=dispatcher,
            retry_allowed=self.request.retries < (self.max_retries or 0),
            catalog=RULES,
        )


@app.task(bind=True, base=TrackedTask, name="analysis.code_scan", mark_completed=False)
def code_scan(self: TrackedTask, *, org_id: str, job_id: str) -> None:
    """Analyze one uploaded codebase archive in the sandbox and persist findings atomically."""
    with runtime.session_factory()() as session:
        run_code_scan(
            session,
            UUID(org_id),
            UUID(job_id),
            store=runtime.artifact_store(),
            policy=runtime.artifact_policy(),
            registry=registry,
            gate=runtime.scanner_gate(),
            events=dispatcher,
            retry_allowed=self.request.retries < (self.max_retries or 0),
            catalog=RULES,
        )


@app.task(bind=True, base=TrackedTask, name="analysis.verify_repo", mark_completed=False)
def verify_repo(self: TrackedTask, *, org_id: str, job_id: str) -> None:
    """Verify `.attacksurf-verify` inside a fetched pack in the sandbox (#89)."""
    with runtime.session_factory()() as session:
        run_repo_verification(
            session,
            UUID(org_id),
            UUID(job_id),
            store=runtime.artifact_store(),
            sandbox=runtime.sandbox_runner(),
            queue=CeleryTaskQueue(app),
            retry_allowed=self.request.retries < (self.max_retries or 0),
        )
