"""Codebase analysis rules: secrets (#212, ADR 0035), dependencies (#93), CI/CD, Docker &
IaC (#95), and SAST (#94)."""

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

CI_PULL_REQUEST_TARGET_CHECKOUT = Rule(
    id="code.ci.pull_request_target_checkout",
    title="GitHub Actions workflow checks out pull request head under pull_request_target",
    description=(
        "A workflow triggered by pull_request_target checks out untrusted pull request head code. "
        "Because pull_request_target runs in the context of the base repository with access to "
        "secrets and write tokens, executing PR code enables repository compromise."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Switch the trigger on $target to pull_request when building or testing PR code, or avoid "
        "checking out the untrusted pull request head ref inside a pull_request_target workflow."
    ),
    references=(
        "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",
    ),
)

CI_SCRIPT_INJECTION = Rule(
    id="code.ci.script_injection",
    title="Untrusted GitHub event expression interpolated into workflow run script",
    description=(
        "A workflow run step directly interpolates a github.event.* expression. "
        "Attacker-controlled event fields such as PR titles, branch names, or issue bodies can "
        "inject arbitrary shell commands into the runner."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Pass github.event.* values through an intermediate env: variable in the workflow step on "
        "$target and reference the shell variable quoted instead of interpolating ${{ ... }} "
        "directly into run:."
    ),
    references=(
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections",
    ),
)

CI_UNPINNED_ACTION = Rule(
    id="code.ci.unpinned_action",
    title="Third-party GitHub Action is not pinned to a full commit SHA",
    description=(
        "A workflow references a third-party GitHub Action by a mutable tag or branch instead of a "
        "full 40-character commit SHA. If the upstream tag is moved or compromised, malicious code "
        "runs inside the CI pipeline."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Pin third-party actions in $target to a full 40-character commit SHA (with an optional "
        "version comment) and review updates before bumping the pin."
    ),
    references=(
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions",
    ),
)

CI_EXCESSIVE_PERMISSIONS = Rule(
    id="code.ci.excessive_permissions",
    title="GitHub Actions workflow grants write-all or omits permissions",
    description=(
        "A GitHub Actions workflow grants permissions: write-all or leaves token permissions "
        "unspecified, relying on repository defaults that may grant broad write access to "
        "GITHUB_TOKEN."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Declare explicit least-privilege top-level permissions (for example permissions: "
        "{ contents: read }) in the workflow on $target and grant additional scopes only on jobs "
        "that require them."
    ),
    references=(
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication#modifying-the-permissions-for-the-github_token",
    ),
)

DOCKER_ROOT_USER = Rule(
    id="code.docker.root_user",
    title="Dockerfile runs container as root without a non-root USER",
    description=(
        "The final build stage of a Dockerfile omits a non-root USER instruction or explicitly "
        "switches back to root (UID 0), increasing the impact of a container compromise."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Create a dedicated unprivileged account and add a non-root USER instruction (such as "
        "USER 65532:65532) to the final stage of the Dockerfile in $target."
    ),
    references=("https://docs.docker.com/build/building/best-practices/#user",),
)

DOCKER_ADD_REMOTE_URL = Rule(
    id="code.docker.add_remote_url",
    title="Dockerfile uses ADD with a remote URL",
    description=(
        "A Dockerfile uses ADD to fetch a remote URL. Unlike curl or wget with explicit checksum "
        "verification, remote ADD fetches unverified content into image layers without cleanup."
    ),
    default_severity=Severity.MEDIUM,
    remediation=(
        "Replace remote ADD instructions in $target with an explicit download step that verifies "
        "a pinned SHA-256 checksum and removes temporary archives in the same RUN layer."
    ),
    references=("https://docs.docker.com/build/building/best-practices/#add-or-copy",),
)

DOCKER_SECRET_IN_ENV = Rule(
    id="code.docker.secret_in_env",
    title="Dockerfile embeds a secret or credential in ENV or ARG",
    description=(
        "A Dockerfile assigns a literal secret or credential value inside an ENV or ARG "
        "instruction. Values in ENV and ARG persist in image metadata, layer history, and runtime "
        "environments."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Rotate the exposed credential immediately, remove literal secret defaults from ENV and "
        "ARG in $target, and inject build secrets with BuildKit --mount=type=secret or runtime "
        "secret managers."
    ),
    references=("https://docs.docker.com/build/building/secrets/",),
)

DOCKER_LATEST_TAG = Rule(
    id="code.docker.latest_tag",
    title="Dockerfile base image uses :latest or an unpinned tag",
    description=(
        "A Dockerfile FROM instruction uses the mutable :latest tag or omits a tag and digest, "
        "causing non-reproducible builds that silently pull upstream changes."
    ),
    default_severity=Severity.LOW,
    remediation=(
        "Pin base images in $target to a specific version tag and immutable SHA-256 digest "
        "(image:tag@sha256:...)."
    ),
    references=("https://docs.docker.com/build/building/best-practices/#from",),
)

IAC_PUBLIC_BUCKET = Rule(
    id="code.iac.public_bucket",
    title="Cloud storage bucket allows public access",
    description=(
        "Infrastructure-as-Code configuration defines a cloud storage bucket (AWS S3, Google "
        "Cloud Storage, or Azure Blob Storage) without public-access blocks or with a public ACL "
        "or policy."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Disable public ACLs and anonymous IAM bindings on the storage bucket in $target and "
        "enable full public-access block controls."
    ),
    references=(
        "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    ),
)

IAC_OPEN_INGRESS = Rule(
    id="code.iac.open_ingress",
    title="Infrastructure firewall or security group allows unrestricted 0.0.0.0/0 ingress",
    description=(
        "Infrastructure-as-Code configuration permits inbound network traffic from 0.0.0.0/0 (any "
        "IP address) to a security group, network ACL, or firewall rule."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Restrict ingress CIDR blocks in $target to specific trusted IP ranges, VPN gateways, or "
        "private security-group references instead of 0.0.0.0/0."
    ),
    references=("https://cwe.mitre.org/data/definitions/284.html",),
)

IAC_PRIVILEGED_POD = Rule(
    id="code.iac.privileged_pod",
    title="Kubernetes workload runs a privileged container",
    description=(
        "A Kubernetes manifest sets securityContext.privileged: true on a container, granting "
        "near-host root capabilities and weakening container isolation."
    ),
    default_severity=Severity.HIGH,
    remediation=(
        "Set securityContext.privileged to false (or omit it), drop unnecessary Linux "
        "capabilities, and run containers as non-root in $target."
    ),
    references=("https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline",),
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
    VULNERABLE_DEPENDENCY,
    CI_PULL_REQUEST_TARGET_CHECKOUT,
    CI_SCRIPT_INJECTION,
    CI_UNPINNED_ACTION,
    CI_EXCESSIVE_PERMISSIONS,
    DOCKER_ROOT_USER,
    DOCKER_ADD_REMOTE_URL,
    DOCKER_SECRET_IN_ENV,
    DOCKER_LATEST_TAG,
    IAC_PUBLIC_BUCKET,
    IAC_OPEN_INGRESS,
    IAC_PRIVILEGED_POD,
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
