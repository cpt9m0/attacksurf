"""JSON API v1 blueprint. Routes are added per feature (assets, scans, findings).

Session-authenticated like the UI (writes need the `X-CSRFToken` header); API tokens are a
later decision (ADR 0009).
"""

from dataclasses import asdict
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

import structlog
from flask import Blueprint, Response, jsonify, request, url_for
from flask_login import current_user
from werkzeug.exceptions import HTTPException

from attacksurf.domain.accounts import Role
from attacksurf.domain.assets import (
    AssetError,
    AssetNotFound,
    AssetType,
    DomainAlreadyAdded,
    UrlAlreadyAdded,
)
from attacksurf.domain.findings import (
    FindingError,
    FindingNotFound,
    FindingStatus,
    InvalidFindingTransition,
)
from attacksurf.domain.github_app import (
    GitHubApiError,
    GitHubAppError,
    GitHubAppNotConfigured,
    GitHubInstallationConflict,
    GitHubInstallationNotFound,
    GitHubInstallationRevoked,
)
from attacksurf.domain.scans import (
    ScanAlreadyActive,
    ScanError,
    ScanNotFound,
    ScanNotQueued,
    ScanRateLimited,
)
from attacksurf.scanners.profiles import PROFILES
from attacksurf.scanners.registry import registry
from attacksurf.services import (
    asset_views,
    binary_views,
    finding_views,
    repo_views,
    scan_views,
    summary_views,
)
from attacksurf.services import assets as assets_service
from attacksurf.services import binaries as binaries_service
from attacksurf.services import findings as findings_service
from attacksurf.services import github_app as github_app_service
from attacksurf.services import repos as repos_service
from attacksurf.services import risk_chains as risk_chains_service
from attacksurf.services import scans as scans_service
from attacksurf.web import github as github_web
from attacksurf.web.asset_params import parse_asset_filter
from attacksurf.web.auth import get_settings, require_role
from attacksurf.web.db import get_session
from attacksurf.web.finding_params import parse_finding_filter
from attacksurf.web.queue import get_task_queue
from attacksurf.web.scan_params import parse_scan_filter

if TYPE_CHECKING:
    from _typeshed import DataclassInstance

bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")

log = structlog.get_logger(__name__)


@bp.get("/assets")
def list_assets() -> Response:
    flt, page = parse_asset_filter(request.args)
    result = asset_views.list_assets(get_session(), _org_id(), flt, page)
    return jsonify(
        items=[_json(row) for row in result.items],
        page=result.page,
        pages=result.pages,
        total=result.total,
    )


@bp.post("/assets")
def add_asset() -> Response:
    body = request.get_json(silent=True)
    value = body.get("value") if isinstance(body, dict) else None
    raw_type = body.get("type") if isinstance(body, dict) else None
    if not isinstance(value, str):
        return _error(422, 'Send a JSON object with a "value" string.')
    if raw_type is not None and (
        not isinstance(raw_type, str)
        or raw_type not in {AssetType.DOMAIN.value, AssetType.URL.value}
    ):
        return _error(422, 'Optional "type" must be "domain" or "url".')
    session = get_session()
    try:
        if raw_type == AssetType.URL.value:
            asset = assets_service.add_url_asset(
                session,
                _org_id(),
                value,
                actor_id=current_user.session_user.user_id,
            )
        else:
            asset = assets_service.add_root_domain(
                session,
                _org_id(),
                value,
                actor_id=current_user.session_user.user_id,
                scan_default_frequency=get_settings().scan_default_frequency,
            )
    except AssetError as exc:
        return _asset_error(exc)
    response = jsonify(_json(asset_views.get_asset(session, _org_id(), asset.id)))
    response.status_code = 201
    response.headers["Location"] = url_for("api_v1.get_asset", asset_id=asset.id)
    return response


@bp.get("/assets/<uuid:asset_id>")
def get_asset(asset_id: UUID) -> Response:
    try:
        detail = asset_views.get_asset_detail(get_session(), _org_id(), asset_id)
    except AssetNotFound as exc:
        return _asset_error(exc)
    return jsonify(_json(detail))


@bp.put("/assets/<uuid:asset_id>/tags")
def set_asset_tags(asset_id: UUID) -> Response:
    """Replace an asset's user-managed tags (needs `X-CSRFToken`)."""
    body = request.get_json(silent=True)
    raw_tags = body.get("tags") if isinstance(body, dict) else None
    if not isinstance(raw_tags, list) or not all(isinstance(item, str) for item in raw_tags):
        return _error(422, 'Send {"tags": ["tag", ...]}.')
    session = get_session()
    try:
        assets_service.set_asset_tags(
            session,
            _org_id(),
            asset_id,
            raw_tags,
            actor_id=current_user.session_user.user_id,
        )
    except AssetError as exc:
        return _asset_error(exc)
    return jsonify(_json(asset_views.get_asset(session, _org_id(), asset_id)))


@bp.get("/assets/<uuid:asset_id>/findings")
def list_asset_findings(asset_id: UUID) -> Response:
    try:
        findings = asset_views.list_asset_findings(get_session(), _org_id(), asset_id)
    except AssetNotFound as exc:
        return _asset_error(exc)
    return jsonify(items=[_json(f) for f in findings])


@bp.get("/assets/<uuid:asset_id>/scans")
def list_asset_scans(asset_id: UUID) -> Response:
    try:
        scans = asset_views.list_asset_scans(get_session(), _org_id(), asset_id)
    except AssetNotFound as exc:
        return _asset_error(exc)
    return jsonify(items=[_json(s) for s in scans])


@bp.get("/findings")
def list_findings() -> Response:
    """The findings list: same filters, sort and pagination as the UI page."""
    flt, page = parse_finding_filter(request.args)
    result = finding_views.list_findings(get_session(), _org_id(), flt, page)
    return jsonify(
        items=[_json(row) for row in result.items],
        page=result.page,
        pages=result.pages,
        total=result.total,
        latest_scan_id=result.latest_scan_id,
    )


@bp.get("/findings/<uuid:finding_id>")
def get_finding(finding_id: UUID) -> Response:
    try:
        detail = finding_views.get_finding_detail(get_session(), _org_id(), finding_id)
    except FindingNotFound:
        return _error(404, "Finding not found.")
    return jsonify(_json(detail))


@bp.post("/findings/<uuid:finding_id>/status")
def change_finding_status(finding_id: UUID) -> Response:
    """Accept risk, mark false positive or reopen one finding (needs `X-CSRFToken`)."""
    body = request.get_json(silent=True)
    parsed = _parse_status_body(body)
    if parsed is None:
        return _error(422, 'Send {"status": "accepted_risk" | "false_positive" | "open"}.')
    status, comment = parsed
    try:
        findings_service.change_finding_status(
            get_session(),
            _org_id(),
            finding_id,
            status,
            actor_id=current_user.session_user.user_id,
            comment=comment,
        )
    except FindingNotFound:
        return _error(404, "Finding not found.")
    except (InvalidFindingTransition, FindingError) as exc:
        return _finding_error(exc)
    return jsonify(id=str(finding_id), status=status.value)


@bp.post("/findings/bulk-status")
def bulk_change_finding_status() -> Response:
    """Apply one status decision to up to 50 findings; all-or-nothing."""
    body = request.get_json(silent=True)
    parsed = _parse_status_body(body)
    if parsed is None or not isinstance(body, dict):
        return _error(422, 'Send {"finding_ids": [...], "status": "...", "comment": "..."}.')
    status, comment = parsed
    raw_ids = body.get("finding_ids")
    if not isinstance(raw_ids, list) or not all(isinstance(item, str) for item in raw_ids):
        return _error(422, '"finding_ids" must be a list of UUID strings.')
    try:
        finding_ids = tuple(UUID(item) for item in raw_ids)
    except ValueError:
        return _error(422, '"finding_ids" must be a list of UUID strings.')
    try:
        changed = findings_service.change_findings_status(
            get_session(),
            _org_id(),
            finding_ids,
            status,
            actor_id=current_user.session_user.user_id,
            comment=comment,
        )
    except FindingNotFound:
        return _error(404, "Finding not found.")
    except (InvalidFindingTransition, FindingError) as exc:
        return _finding_error(exc)
    return jsonify(updated=changed)


@bp.get("/scans")
def list_scans() -> Response:
    flt, page = parse_scan_filter(request.args)
    result = scan_views.list_scans(get_session(), _org_id(), flt, page)
    return jsonify(
        items=[_json(row) for row in result.items],
        page=result.page,
        pages=result.pages,
        total=result.total,
    )


@bp.post("/scans")
def create_scan() -> Response:
    """Queue a scan of a root domain (session auth, writes need the `X-CSRFToken` header).

    The service refuses unknown profiles, inactive or foreign roots, a second concurrent
    scan of the same root (409, with the running scan's id) and starts over the hourly
    quota (429). A broker failure is already recorded as a failed scan (503 here).
    """
    body = request.get_json(silent=True)
    parsed = _parse_scan_body(body)
    if parsed is None:
        return _error(422, 'Send a JSON object with a "root_asset_id" UUID string.')
    root_id, profile = parsed
    session = get_session()
    try:
        scan = scans_service.start_scan(
            session,
            get_task_queue(),
            org_id=_org_id(),
            root_asset_id=root_id,
            profile=profile,
            registry=registry,
            profiles=PROFILES,
            max_starts_per_hour=get_settings().scan_max_starts_per_hour,
            actor_id=current_user.session_user.user_id,
        )
    except HTTPException:
        raise
    except Exception as exc:
        error = _scan_start_error(exc)
        if error is not None:
            return error
        # Broker down: the scan row is already marked failed.
        log.warning("scan not queued", error=type(exc).__name__)
        return _error(503, "The scan could not be queued. Try again in a moment.")
    detail = scan_views.get_scan_detail(session, _org_id(), scan.id)
    response = jsonify(_json(detail))
    response.status_code = 201
    response.headers["Location"] = url_for("api_v1.get_scan", scan_id=scan.id)
    return response


@bp.get("/scans/<uuid:scan_id>")
def get_scan(scan_id: UUID) -> Response:
    try:
        detail = scan_views.get_scan_detail(get_session(), _org_id(), scan_id)
    except ScanNotFound:
        return _error(404, "Scan not found.")
    return jsonify(_json(detail))


@bp.get("/exposure-summary")
def get_exposure_summary() -> Response:
    """Latest org-level AI exposure summary and validated cross-module risk chains (#111)."""
    view = summary_views.get_org_exposure_summary(get_session(), _org_id())
    return jsonify(
        state=view.state.value,
        notice=view.notice,
        candidate_count=view.candidate_count,
        is_stale=view.is_stale,
        summary=(
            view.summary.model_dump(mode="json", exclude={"risk_chains"})
            if view.summary is not None
            else None
        ),
        risk_chains=[_json(chain) for chain in view.risk_chains],
    )


@bp.post("/exposure-summary/refresh")
def refresh_exposure_summary() -> Response:
    """Queue a fresh cross-module risk-chain analysis (needs `X-CSRFToken`), `202` with job."""
    try:
        job = risk_chains_service.queue_org_risk_chains(
            get_session(), get_task_queue(), _org_id(), force=True
        )
    except HTTPException:
        raise
    except Exception as exc:
        log.warning("org risk chains refresh failed", error=type(exc).__name__)
        return _error(503, "Risk-chain analysis could not be queued. Try again in a moment.")
    if job is None:
        return _error(503, "Risk-chain analysis could not be queued. Try again in a moment.")
    response = jsonify(job_id=str(job.id), status=job.status.value)
    response.status_code = 202
    return response


@bp.get("/repositories")
def list_repositories() -> Response:
    """The org's code repositories: source, last scan revision and open findings by category."""
    result = repo_views.list_repositories(
        get_session(), _org_id(), _page_arg(request.args.get("page"))
    )
    return jsonify(
        items=[_json(row) for row in result.items],
        page=result.page,
        pages=result.pages,
        total=result.total,
    )


@bp.get("/repositories/<uuid:repo_id>")
def get_repository(repo_id: UUID) -> Response:
    """One repository with its manifest, AI summary, scans and grouped findings (#97, #100)."""
    session = get_session()
    org_id = _org_id()
    try:
        detail = repo_views.get_repository(session, org_id, repo_id)
    except AssetNotFound as exc:
        return _asset_error(exc)
    _, summary = summary_views.get_latest_repo_summary(session, org_id, repo_id)
    payload = _json(detail)
    if isinstance(payload, dict):
        payload["ai_summary"] = (
            summary.repo_summary.model_dump(mode="json")
            if summary is not None and summary.repo_summary is not None
            else None
        )
    return jsonify(payload)


@bp.post("/repositories/<uuid:repo_id>/rescan")
def rescan_repository(repo_id: UUID) -> Response:
    """Queue a fresh analysis of the stored snapshot (needs `X-CSRFToken`), `201` with its scan."""
    session = get_session()
    try:
        scan = repos_service.start_repo_rescan(
            session,
            get_task_queue(),
            org_id=_org_id(),
            asset_id=repo_id,
            actor_id=current_user.session_user.user_id,
            max_starts_per_hour=get_settings().scan_max_starts_per_hour,
        )
    except HTTPException:
        raise
    except ScanNotQueued as exc:
        return _error(503, str(exc))
    except Exception as exc:
        error = _scan_start_error(exc)
        if error is not None:
            return error
        log.warning("repository rescan not queued", error=type(exc).__name__)
        return _error(503, "The scan could not be queued. Try again in a moment.")
    detail = scan_views.get_scan_detail(session, _org_id(), scan.id)
    response = jsonify(_json(detail))
    response.status_code = 201
    response.headers["Location"] = url_for("api_v1.get_scan", scan_id=scan.id)
    return response


@bp.get("/binaries")
def list_binaries() -> Response:
    """The org's uploaded binaries and mobile apps (#108)."""
    result = binary_views.list_binaries(
        get_session(), _org_id(), _page_arg(request.args.get("page"))
    )
    return jsonify(
        items=[_json(row) for row in result.items],
        page=result.page,
        pages=result.pages,
        total=result.total,
    )


@bp.get("/binaries/<uuid:binary_id>")
def get_binary(binary_id: UUID) -> Response:
    """One binary with hashes, AI summary, hardening, mobile panels, and findings (#108, #110)."""
    session = get_session()
    org_id = _org_id()
    try:
        detail = binary_views.get_binary(session, org_id, binary_id)
    except AssetNotFound as exc:
        return _asset_error(exc)
    _, summary = summary_views.get_latest_binary_summary(session, org_id, binary_id)
    payload = _json(detail)
    if isinstance(payload, dict):
        payload["ai_summary"] = (
            summary.binary_summary.model_dump(mode="json")
            if summary is not None and summary.binary_summary is not None
            else None
        )
    return jsonify(payload)


@bp.post("/binaries/<uuid:binary_id>/rescan")
def rescan_binary(binary_id: UUID) -> Response:
    """Queue a fresh analysis of the stored binary artifact (needs `X-CSRFToken`)."""
    session = get_session()
    try:
        scan = binaries_service.start_binary_rescan(
            session,
            get_task_queue(),
            org_id=_org_id(),
            asset_id=binary_id,
            actor_id=current_user.session_user.user_id,
            max_starts_per_hour=get_settings().scan_max_starts_per_hour,
        )
    except HTTPException:
        raise
    except ScanNotQueued as exc:
        return _error(503, str(exc))
    except Exception as exc:
        error = _scan_start_error(exc)
        if error is not None:
            return error
        log.warning("binary rescan not queued", error=type(exc).__name__)
        return _error(503, "The scan could not be queued. Try again in a moment.")
    detail = scan_views.get_scan_detail(session, _org_id(), scan.id)
    response = jsonify(_json(detail))
    response.status_code = 201
    response.headers["Location"] = url_for("api_v1.get_scan", scan_id=scan.id)
    return response


def _page_arg(raw: str | None) -> int:
    """`?page=N`, defaulting to page 1 for a missing or malformed value."""
    try:
        return max(1, int(raw or "1"))
    except ValueError:
        return 1


def _parse_scan_body(body: Any) -> tuple[UUID, str] | None:
    """`(root_id, profile)` from a `POST /scans` body, or None when it is malformed."""
    fields = body if isinstance(body, dict) else {}
    root_raw = fields.get("root_asset_id")
    profile = fields.get("profile") or "dns_passive"
    if not isinstance(root_raw, str) or not isinstance(profile, str):
        return None
    try:
        return UUID(root_raw), profile
    except ValueError:
        return None


def _scan_start_error(exc: Exception) -> Response | None:
    """The response for a `start_scan` refusal, or None for a broker failure (503)."""
    if isinstance(exc, ScanAlreadyActive):
        response = jsonify(error="Conflict", message=str(exc), scan_id=str(exc.scan_id))
        response.status_code = 409
        return response
    if isinstance(exc, ScanRateLimited):
        return _error(429, str(exc))
    if isinstance(exc, AssetNotFound):
        return _asset_error(exc)
    if isinstance(exc, ScanError):
        return _error(422, str(exc))
    return None


@bp.post("/assets/<uuid:asset_id>/archive")
@require_role(Role.ADMIN)
def archive_asset(asset_id: UUID) -> Response:
    session = get_session()
    try:
        assets_service.archive_root_domain(
            session, _org_id(), asset_id, actor_id=current_user.session_user.user_id
        )
    except AssetNotFound as exc:
        return _asset_error(exc)
    return jsonify(_json(asset_views.get_asset(session, _org_id(), asset_id)))


@bp.get("/github/installations")
def list_github_installations() -> Response:
    """List this organization's connected GitHub App installations (#90)."""
    rows = github_app_service.list_installations(get_session(), _org_id())
    return jsonify(items=[_json(row) for row in rows])


@bp.get("/github/installations/<uuid:installation_pk>/repositories")
@require_role(Role.ADMIN)
def list_github_installation_repositories(installation_pk: UUID) -> Response:
    """List accessible repositories for one organization's active GitHub App installation."""
    session = get_session()
    try:
        github_app_service.get_installation(session, _org_id(), installation_pk)
        client = github_web.get_github_app_client()
        try:
            installation, repos = github_app_service.list_installation_repositories(
                session,
                client,
                org_id=_org_id(),
                installation_pk=installation_pk,
            )
        finally:
            client.close()
    except GitHubAppError as exc:
        return _github_error(exc)
    return jsonify(
        installation=_json(installation),
        items=[_json(repo) for repo in repos],
    )


@bp.post("/github/installations/<uuid:installation_pk>/repositories")
@require_role(Role.ADMIN)
def import_github_installation_repositories(installation_pk: UUID) -> Response:
    """Import selected repositories from a GitHub App installation into `repo` assets."""
    body = request.get_json(silent=True)
    raw_repos = body.get("repositories") if isinstance(body, dict) else None
    if not isinstance(raw_repos, list) or not all(isinstance(item, str) for item in raw_repos):
        return _error(422, 'Send {"repositories": ["owner/name", ...]}.')
    session = get_session()
    try:
        github_app_service.get_installation(session, _org_id(), installation_pk)
        client = github_web.get_github_app_client()
        try:
            result = github_app_service.import_repositories(
                session,
                client,
                org_id=_org_id(),
                installation_pk=installation_pk,
                selected_full_names=raw_repos,
                actor_id=current_user.session_user.user_id,
            )
        finally:
            client.close()
    except GitHubAppError as exc:
        return _github_error(exc)
    return jsonify(_json(result))


@bp.post("/github/installations/<uuid:installation_pk>/disconnect")
@require_role(Role.ADMIN)
def disconnect_github_installation(installation_pk: UUID) -> Response:
    """Disconnect one organization's GitHub App installation."""
    try:
        view = github_app_service.disconnect_installation(
            get_session(),
            org_id=_org_id(),
            installation_pk=installation_pk,
            actor_id=current_user.session_user.user_id,
        )
    except GitHubAppError as exc:
        return _github_error(exc)
    return jsonify(_json(view))


def _github_error(exc: GitHubAppError) -> Response:
    if isinstance(exc, GitHubInstallationNotFound):
        return _error(404, str(exc))
    if isinstance(exc, (GitHubInstallationConflict, GitHubInstallationRevoked)):
        return _error(409, str(exc))
    if isinstance(exc, (GitHubAppNotConfigured, GitHubApiError)):
        return _error(503, str(exc))
    return _error(422, str(exc))


def _parse_status_body(body: Any) -> tuple[FindingStatus, str | None] | None:
    """`(status, comment)` from a JSON body, or None when the shape is wrong."""
    if not isinstance(body, dict):
        return None
    raw = body.get("status")
    if not isinstance(raw, str):
        return None
    try:
        status = FindingStatus(raw)
    except ValueError:
        return None
    comment = body.get("comment")
    if comment is not None and not isinstance(comment, str):
        return None
    return status, comment


def _finding_error(exc: FindingError) -> Response:
    if isinstance(exc, InvalidFindingTransition):
        return _error(409, str(exc))
    return _error(422, str(exc))


def _org_id() -> UUID:
    return current_user.session_user.org_id


def _asset_error(exc: AssetError) -> Response:
    # Asset error messages are written for users and never carry other orgs' data.
    if isinstance(exc, AssetNotFound):
        return _error(404, str(exc))
    if isinstance(exc, (DomainAlreadyAdded, UrlAlreadyAdded)):
        return _error(409, str(exc))
    return _error(422, str(exc))


def _error(status: int, message: str) -> Response:
    names = {
        404: "Not Found",
        409: "Conflict",
        422: "Unprocessable Entity",
        429: "Too Many Requests",
        503: "Service Unavailable",
    }
    response = jsonify(error=names[status], message=message)
    response.status_code = status
    return response


def _json(row: "DataclassInstance") -> dict[str, Any]:
    """Dataclass → JSON-ready dict: ISO 8601 datetimes (Flask would send HTTP dates)."""
    return _jsonable(asdict(row))


def _jsonable(value: Any) -> Any:
    match value:
        case datetime():
            return value.isoformat()
        case UUID():
            return str(value)
        case dict():
            return {key: _jsonable(item) for key, item in value.items()}
        case list() | tuple():
            return [_jsonable(item) for item in value]
        case _:
            return value
