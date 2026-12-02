"""Codebase secret-scanning rules (#212, ADR 0035)."""

from attacksurf.domain.findings import Severity
from attacksurf.domain.rules.catalog import Rule

AWS_ACCESS_KEY = Rule(
    id="code.secrets.aws_access_key",
    title="Hardcoded AWS access key in repository",
    description=(
        "An AWS access key or Bedrock API key pattern was detected in repository files. "
        "Committed credentials can be extracted by anyone with read access to the source tree."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Revoke and rotate the exposed AWS credential in IAM immediately, replace it with "
        "short-lived IAM roles or environment injection, and remove it from $target."
    ),
    references=(
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    ),
)

GITHUB_TOKEN = Rule(
    id="code.secrets.github_token",
    title="Hardcoded GitHub token in repository",
    description=(
        "A GitHub personal access, OAuth, app, or refresh token was detected in repository files."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Revoke the exposed GitHub token in GitHub settings immediately, issue a least-privilege "
        "replacement via secrets management, and remove it from $target."
    ),
    references=(
        "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
    ),
)

GITLAB_TOKEN = Rule(
    id="code.secrets.gitlab_token",
    title="Hardcoded GitLab token in repository",
    description=(
        "A GitLab personal access, deploy, runner, or CI/CD token was detected in repository files."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Revoke and rotate the exposed GitLab token immediately, store replacements in CI/CD "
        "variables or a secret store, and remove it from $target."
    ),
    references=("https://docs.gitlab.com/ee/security/tokens/",),
)

PRIVATE_KEY = Rule(
    id="code.secrets.private_key",
    title="Private cryptographic key committed to repository",
    description=(
        "A PEM-encoded private key block was detected in repository files. Exposure compromises "
        "TLS, SSH, or signing trust for systems relying on the key."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Revoke any certificates or authorized keys paired with this key, generate a new key pair "
        "outside the repository, and remove the private key from $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/321.html",),
)

SLACK_WEBHOOK = Rule(
    id="code.secrets.slack_webhook",
    title="Hardcoded Slack incoming webhook URL in repository",
    description=(
        "A Slack incoming webhook URL was detected in repository files. Anyone holding the URL "
        "can post arbitrary messages into the target channel."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Regenerate or revoke the Slack webhook in workspace app settings, inject the new URL via "
        "runtime configuration, and remove it from $target."
    ),
    references=("https://api.slack.com/messaging/webhooks",),
)

SLACK_TOKEN = Rule(
    id="code.secrets.slack_token",
    title="Hardcoded Slack API token in repository",
    description=(
        "A Slack bot, user, app, or configuration token was detected in repository files."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Revoke and rotate the Slack token in workspace app settings, move it to runtime secret "
        "configuration, and remove it from $target."
    ),
    references=("https://api.slack.com/authentication/token-types",),
)

STRIPE_KEY = Rule(
    id="code.secrets.stripe_key",
    title="Hardcoded Stripe API key in repository",
    description=("A Stripe API secret or restricted key was detected in repository files."),
    default_severity=Severity.HIGH,
    remediation=(
        "Roll the exposed key in the Stripe Dashboard immediately, supply the replacement via "
        "environment or secret manager configuration, and remove it from $target."
    ),
    references=("https://docs.stripe.com/keys",),
)

GOOGLE_API_KEY = Rule(
    id="code.secrets.google_api_key",
    title="Hardcoded Google API key in repository",
    description=(
        "A Google Cloud / Maps / Firebase API key pattern was detected in repository files."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Regenerate the API key in Google Cloud Console, restrict its allowed APIs and referrers "
        "or IPs, and remove it from $target."
    ),
    references=("https://cloud.google.com/docs/authentication/api-keys",),
)

GENERIC_API_KEY = Rule(
    id="code.secrets.generic_api_key",
    title="Potential hardcoded API key or secret in repository",
    description=(
        "A high-entropy assignment matching a generic API key, token, or password pattern was "
        "detected in repository files."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Verify whether the value is a real credential. If it is live, rotate it, load it from "
        "a secret manager or environment variable, and remove it from $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/798.html",),
)

OTHER_SECRET = Rule(
    id="code.secrets.other",
    title="Hardcoded credential or secret in repository",
    description=(
        "A secret matching detector rule $gitleaks_rule was detected in repository files."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Review the match for rule $gitleaks_rule on $target. If it is an active credential, "
        "rotate it immediately and move it to runtime secret storage."
    ),
    references=("https://cwe.mitre.org/data/definitions/798.html",),
)

VULNERABLE_DEPENDENCY = Rule(
    id="code.deps.vulnerable",
    title="Repository uses a dependency with known vulnerabilities",
    description=(
        "A lockfile or manifest in the repository declares a third-party package version matching "
        "known advisories in the offline OSV vulnerability database, enriched with CISA KEV and "
        "FIRST EPSS signals when available. Matches derived only from manifests without a "
        "lockfile carry low confidence."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Upgrade $package ($ecosystem) from $version to $fixed_version in $target to address "
        "$advisory_summary, prioritizing any advisories linked to CISA KEV entries."
    ),
    references=(
        "https://osv.dev/",
        "https://nvd.nist.gov/",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "https://www.first.org/epss/",
    ),
)

INTERNAL_HOST = Rule(
    id="code.references.internal_host",
    title="Internal endpoint in repository configuration",
    description="Repository configuration contains private addresses or internal hostnames.",
    default_severity=Severity.INFO,
    remediation=(
        "Review whether the configuration on $target is shipped to untrusted environments. "
        "Set internal endpoints at deployment time rather than embedding them in distributed files."
    ),
    references=(),
)

CODE_RULES: tuple[Rule, ...] = (
    INTERNAL_HOST,
    AWS_ACCESS_KEY,
    GITHUB_TOKEN,
    GITLAB_TOKEN,
    PRIVATE_KEY,
    SLACK_WEBHOOK,
    SLACK_TOKEN,
    STRIPE_KEY,
    GOOGLE_API_KEY,
    GENERIC_API_KEY,
    OTHER_SECRET,
    VULNERABLE_DEPENDENCY,
)
