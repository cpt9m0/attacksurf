"""Public webhook endpoints authenticated by HMAC-SHA256 signatures (no session cookie)."""

import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from flask import Blueprint, Response, jsonify, request

from attacksurf.domain.github_app import verify_webhook_signature
from attacksurf.services import github_webhooks
from attacksurf.web.auth import get_settings
from attacksurf.web.db import get_session

bp = Blueprint("webhooks", __name__, url_prefix="/webhooks")


@bp.post("/github")
def github() -> Response:
    """Receive signed GitHub App push and installation webhooks."""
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
    if event not in github_webhooks.HANDLED_EVENTS:
        return jsonify(ok=True, event=event or "unknown", handled=event == "ping")

    return _receive(event, body)


def _receive(event: str, body: dict[str, Any]) -> Response:
    delivery = request.headers.get("X-GitHub-Delivery", "")
    try:
        delivery_id = UUID(delivery)
        if str(delivery_id) != delivery.lower():
            raise ValueError
    except ValueError:
        return _json_error(400, "Bad Request", "Invalid GitHub delivery ID.")
    try:
        handled = github_webhooks.receive_event(
            get_session(), event, delivery_id, body, now=datetime.now(UTC)
        )
    except github_webhooks.InvalidWebhook as exc:
        return _json_error(400, "Bad Request", str(exc))
    result = {"ok": True, "event": event, "handled": handled}
    if isinstance(action := body.get("action"), str) and event != "push":
        result["action"] = action
    return jsonify(result)


def _parse_json_object(payload: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(payload)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _json_error(status: int, error: str, message: str) -> Response:
    response = jsonify(error=error, message=message)
    response.status_code = status
    return response
