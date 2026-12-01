"""Codebase analysis rules: secrets (#212, ADR 0035) and SAST (#94)."""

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

SAST_SQL_INJECTION = Rule(
    id="code.sast.sql_injection",
    title="Potential SQL injection via dynamic query construction",
    description=(
        "A SQL query is built with string formatting, interpolation, or concatenation rather than "
        "parameterized placeholders, allowing untrusted input to alter query structure."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Use parameterized queries or prepared statements with bound variables instead of "
        "interpolating values into SQL strings in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/89.html",),
)

SAST_COMMAND_INJECTION = Rule(
    id="code.sast.command_injection",
    title="Potential OS command injection via shell execution",
    description=(
        "An external command is invoked through a shell or with a dynamically constructed command "
        "string, allowing metacharacters in untrusted input to execute arbitrary commands."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Invoke executables directly with an argument array without a shell, validate arguments "
        "against a strict allowlist, and remove shell invocation in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/78.html",),
)

SAST_TEMPLATE_INJECTION = Rule(
    id="code.sast.template_injection",
    title="Potential server-side template or expression injection",
    description=(
        "A dynamically constructed string is compiled or rendered as a template or expression, "
        "which can lead to arbitrary code execution when untrusted data reaches it."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Render static template files with untrusted values passed only as context variables, "
        "never compiled as template source or expressions in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/1336.html",),
)

SAST_SSRF = Rule(
    id="code.sast.ssrf",
    title="Potential server-side request forgery (SSRF)",
    description=(
        "An outbound HTTP request URL is derived from incoming request data without host or "
        "destination validation, risking access to internal services or cloud metadata endpoints."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Restrict outbound request URLs to a fixed host allowlist, resolve and block private, "
        "loopback, and link-local IP ranges, and disable unsafe redirects in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/918.html",),
)

SAST_UNSAFE_DESERIALIZATION = Rule(
    id="code.sast.unsafe_deserialization",
    title="Unsafe deserialization of untrusted data",
    description=(
        "An unsafe deserializer or dynamic evaluator (such as pickle, unsafe YAML, Java "
        "ObjectInputStream, PHP unserialize, or node-serialize) can execute arbitrary code."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Replace unsafe deserializers with data-only formats such as JSON or safe loaders "
        "(e.g. yaml.safe_load, allowed_classes=false) and validate parsed schemas in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/502.html",),
)

SAST_PATH_TRAVERSAL = Rule(
    id="code.sast.path_traversal",
    title="Potential path traversal in filesystem access",
    description=(
        "A filesystem path is constructed from incoming request data without basename stripping "
        "or root confinement, risking reads or writes outside the intended directory."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Strip directory components with basename or secure_filename, resolve the canonical path, "
        "and verify it remains inside the expected base directory in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/22.html",),
)

SAST_WEAK_CRYPTO = Rule(
    id="code.sast.weak_crypto",
    title="Weak or deprecated cryptographic algorithm",
    description=(
        "Source code uses a broken or deprecated hash or cipher (MD5, SHA-1, DES, 3DES, RC4, or "
        "ECB mode) that does not provide modern collision resistance or confidentiality."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Migrate to SHA-256 or SHA-3 for hashing, Argon2id/scrypt for passwords, and AEAD ciphers "
        "such as AES-GCM or ChaCha20-Poly1305 in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/327.html",),
)

SAST_TLS_VERIFY_DISABLED = Rule(
    id="code.sast.tls_verify_disabled",
    title="TLS certificate verification disabled in code",
    description=(
        "Outbound TLS verification or hostname checking is disabled, exposing connections to "
        "man-in-the-middle interception and credential theft."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Enable default TLS certificate and hostname verification and configure trusted CA "
        "bundles explicitly rather than disabling checks in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/295.html",),
)

SAST_DEBUG_MODE = Rule(
    id="code.sast.debug_mode",
    title="Debug mode enabled in application or production configuration",
    description=(
        "Application debug mode, interactive error handlers, or verbose error display is enabled "
        "unconditionally or in production configuration, risking stack trace and secret exposure."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Disable debug flags and verbose error handlers by default and gate development debugging "
        "strictly behind non-production environment configuration in $target."
    ),
    references=("https://cwe.mitre.org/data/definitions/489.html",),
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
    SAST_SQL_INJECTION,
    SAST_COMMAND_INJECTION,
    SAST_TEMPLATE_INJECTION,
    SAST_SSRF,
    SAST_UNSAFE_DESERIALIZATION,
    SAST_PATH_TRAVERSAL,
    SAST_WEAK_CRYPTO,
    SAST_TLS_VERIFY_DISABLED,
    SAST_DEBUG_MODE,
)
