"""Shared gitleaks-to-catalog secret rule mapping and contract regexes (#92, #103)."""

import re

FALLBACK_RULE_TYPE = "other"

PREVIEW_RE = re.compile(r"^(?:\[redacted\]|…[^…]{2}|[^…]{4}…[^…]{4})$")
RULE_RE = re.compile(r"^[a-z0-9-]{1,64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

GITLEAKS_RULE_TYPES: dict[str, str] = {
    "aws-access-token": "aws_access_key",
    "aws-amazon-bedrock-api-key-long-lived": "aws_access_key",
    "aws-amazon-bedrock-api-key-short-lived": "aws_access_key",
    "github-pat": "github_token",
    "github-fine-grained-pat": "github_token",
    "github-oauth": "github_token",
    "github-app-token": "github_token",
    "github-refresh-token": "github_token",
    "gitlab-pat": "gitlab_token",
    "gitlab-pat-routable": "gitlab_token",
    "gitlab-deploy-token": "gitlab_token",
    "gitlab-runner-authentication-token": "gitlab_token",
    "gitlab-runner-authentication-token-routable": "gitlab_token",
    "gitlab-cicd-job-token": "gitlab_token",
    "gitlab-incoming-mail-token": "gitlab_token",
    "gitlab-feed-token": "gitlab_token",
    "gitlab-feature-flag-client-token": "gitlab_token",
    "gitlab-kubernetes-agent-token": "gitlab_token",
    "gitlab-oauth-app-secret": "gitlab_token",
    "gitlab-ptt": "gitlab_token",
    "gitlab-rrt": "gitlab_token",
    "gitlab-scim-token": "gitlab_token",
    "gitlab-session-cookie": "gitlab_token",
    "private-key": "private_key",
    "slack-webhook-url": "slack_webhook",
    "slack-access-token": "slack_token",
    "slack-bot-token": "slack_token",
    "slack-user-token": "slack_token",
    "slack-app-token": "slack_token",
    "slack-config-access-token": "slack_token",
    "slack-config-refresh-token": "slack_token",
    "slack-legacy-bot-token": "slack_token",
    "slack-legacy-token": "slack_token",
    "slack-legacy-workspace-token": "slack_token",
    "stripe-access-token": "stripe_key",
    "gcp-api-key": "google_api_key",
    "generic-api-key": "generic_api_key",
}


def map_gitleaks_rule_for(prefix: str, gitleaks_rule: str) -> str:
    """Map a raw gitleaks detector ID to `<prefix>.<type>` with `<prefix>.other` fallback."""
    rule_type = GITLEAKS_RULE_TYPES.get(gitleaks_rule, FALLBACK_RULE_TYPE)
    return f"{prefix}.{rule_type}"
