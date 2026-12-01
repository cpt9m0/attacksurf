"""Public webhook endpoints authenticated by HMAC-SHA256 signatures (no session cookie)."""

import json
from typing import Any

import structlog
from flask import Blueprint, Response, jsonify, request

from attacksurf.domain.github_app import verify_webhook_signature
from attacksurf.services import github_app as github_app_service
from attacksurf.web.auth import get_settings
from attacksurf.web.db import get_session

bp = Blueprint("webhooks", __name__, url_prefix="/webhooks")
log = structlog.get_logger(__name__)


@bp.post("/github")
def github() -> Response:
    """Receive signed GitHub App webhooks (`installation` events; `push` follows in #91)."""
    secret = get_settings().github_webhook_secret
    if secret is None:
        return _json_error(503, "Service Unavailable", "GitHub webhooks are not configured.")

    payload = request.get_data(cache=False)
    signature = request.headers.get("X-Hub-Signature-256")
    if not verify_webhook_signature(secret.get_secret_value(), payload, signature):
        return _json_error(401, "Unauthorized", "Invalid webhook signature.")

    body = _parse_json_object(payload)
    if body is None:
        return _json_error(400, "Bad Request", "Webhook payload must be a JSON object.")

    event = request.headers.get("X-GitHub-Event", "").strip().lower()
    if event == "installation":
        return _handle_installation_webhook(body)
    return jsonify(ok=True, event=event or "unknown", handled=event == "ping")


def _parse_json_object(payload: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(payload)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _handle_installation_webhook(body: dict[str, Any]) -> Response:
    action = body.get("action")
    installation = body.get("installation")
    if not isinstance(action, str) or not action.strip() or not isinstance(installation, dict):
        return _json_error(400, "Bad Request", "Invalid installation event payload.")
    raw_id = installation.get("id")
    if not isinstance(raw_id, int) or isinstance(raw_id, bool) or raw_id <= 0:
        return _json_error(400, "Bad Request", "Invalid installation ID.")
    account_obj = installation.get("account")
    account_login = account_obj.get("login") if isinstance(account_obj, dict) else None
    account_type = account_obj.get("type") if isinstance(account_obj, dict) else None

    updated = github_app_service.handle_installation_event(
        get_session(),
        action=action.strip().lower(),
        installation_id=raw_id,
        account=account_login if isinstance(account_login, str) else None,
        account_type=account_type if isinstance(account_type, str) else None,
    )
    log.info(
        "github_webhook_installation",
        action=action.strip().lower(),
        installation_id=raw_id,
        handled=updated is not None,
    )
    return jsonify(
        ok=True,
        event="installation",
        action=action.strip().lower(),
        handled=updated is not None,
    )


def _json_error(status: int, error: str, message: str) -> Response:
    response = jsonify(error=error, message=message)
    response.status_code = status
    return response
