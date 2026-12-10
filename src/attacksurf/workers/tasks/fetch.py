"""Repository fetch task entry point (`fetch` queue, ADR 0017). Thin: IDs in, one service call."""

from functools import partial
from uuid import UUID

from attacksurf.infra.github_app import build_github_app_client
from attacksurf.infra.queue import CeleryTaskQueue
from attacksurf.services.github_app import repo_fetch_authorization
from attacksurf.services.repo_fetches import run_repo_fetch
from attacksurf.workers import runtime
from attacksurf.workers.app import app
from attacksurf.workers.base import TrackedTask


@app.task(bind=True, base=TrackedTask, name="fetch.repository", mark_completed=False)
def repository(self: TrackedTask, *, org_id: str, job_id: str) -> None:
    """Fetch a repository over smart HTTP via ScopeGuard and store it encrypted."""
    current = runtime.settings()
    with runtime.session_factory()() as session:
        run_repo_fetch(
            session,
            UUID(org_id),
            UUID(job_id),
            gate=runtime.repo_fetch_gate(),
            store=runtime.artifact_store(),
            policy=runtime.artifact_policy(),
            fetcher=runtime.repo_fetcher(),
            depth=current.repo_history_depth,
            timeout_seconds=float(current.repo_fetch_timeout),
            retry_allowed=self.request.retries < (self.max_retries or 0),
            authorization_provider=partial(
                repo_fetch_authorization,
                session,
                lambda: build_github_app_client(current, runtime.dns_resolver()),
            ),
            queue=CeleryTaskQueue(app),
        )
