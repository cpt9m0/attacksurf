"""ORM models. Alembic autogenerate sees every model imported here."""

from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    Enum,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from attacksurf.domain.accounts import Role
from attacksurf.domain.artifacts import ArtifactKind
from attacksurf.domain.assets import (
    MAX_TAG_LENGTH,
    MAX_URL_LENGTH,
    AssetSource,
    AssetType,
    RelationKind,
)
from attacksurf.domain.findings import (
    FINGERPRINT_LENGTH,
    MAX_LOCATION_LENGTH,
    Confidence,
    EvidenceKind,
    FindingStatus,
    Severity,
)
from attacksurf.domain.github_app import (
    MAX_GITHUB_ACCOUNT_LENGTH,
    MAX_GITHUB_ACCOUNT_TYPE_LENGTH,
    InstallationStatus,
)
from attacksurf.domain.llm import KeySource, ProviderKind
from attacksurf.domain.rules import MAX_RULE_ID_LENGTH
from attacksurf.domain.scans import JobStatus, ScanStatus, ScanTrigger, ScheduleFrequency
from attacksurf.domain.verification import MAX_TOKEN_LENGTH, VerificationMethod, VerificationStatus
from attacksurf.infra.db.base import Base, TenantScoped, Timestamps, UUIDPrimaryKey


def _str_enum(enum_cls: type[StrEnum], name: str) -> Enum:
    """VARCHAR + CHECK, not a native enum: a new value is a constraint change, not ALTER TYPE."""
    return Enum(
        enum_cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=20,
        values_callable=lambda members: [m.value for m in members],
    )


class Org(UUIDPrimaryKey, Timestamps, Base):
    """Tenant. Every tenant-owned row points here via `org_id`."""

    __tablename__ = "orgs"

    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(63), unique=True)
    plan: Mapped[str] = mapped_column(String(20), server_default="free")


class User(UUIDPrimaryKey, Timestamps, Base):
    """A login. Not tenant-scoped: one user can belong to several orgs via memberships."""

    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(254), unique=True)  # stored normalized (lowercase)
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(server_default=text("true"))
    last_login_at: Mapped[datetime | None]


class Membership(TenantScoped, Timestamps, Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("org_id", "user_id"),)

    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[Role] = mapped_column(_str_enum(Role, "role"))


class AuditLog(TenantScoped, Base):
    """Append-only trail of security-relevant actions. `details` must never hold secrets."""

    __tablename__ = "audit_log"

    actor_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(100))  # dotted, e.g. "user.registered"
    target_type: Mapped[str | None] = mapped_column(String(50))
    target_id: Mapped[str | None] = mapped_column(String(100))
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


def _same_org_fk(column: str, target: str, ondelete: str = "CASCADE") -> ForeignKeyConstraint:
    """`(column, org_id) -> target(id, org_id)`: links can only point at the same org's rows."""
    return ForeignKeyConstraint(
        [column, "org_id"], [f"{target}.id", f"{target}.org_id"], ondelete=ondelete
    )


def _same_org_fk_set_null(column: str, target: str) -> ForeignKeyConstraint:
    # Postgres 15+ column list: plain SET NULL would also null org_id (NOT NULL) and fail.
    return _same_org_fk(column, target, ondelete=f"SET NULL ({column})")


class Asset(TenantScoped, Timestamps, Base):
    """Anything an org owns or we discovered for it: domain, subdomain, IP, URL (repo/binary later).

    `value` is always the normalized form (`domain.assets.normalize_asset_value`).
    `parent_id` is the asset a discovered one (or user-added URL under its covering root) was
    linked under. Deleting a parent deletes what points to it via `parent_id`; user-added
    domains, repos, and binaries always have `parent_id IS NULL`.
    """

    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("org_id", "type", "value"),
        # Target of the composite FKs below: links can only point at assets of the same org.
        UniqueConstraint("id", "org_id"),
        ForeignKeyConstraint(
            ["parent_id", "org_id"], ["assets.id", "assets.org_id"], ondelete="CASCADE"
        ),
        CheckConstraint("parent_id IS NULL OR parent_id <> id", name="no_self_parent"),
        CheckConstraint(
            "source = 'discovered' OR parent_id IS NULL OR type = 'url'",
            name="user_asset_is_root",
        ),
        CheckConstraint("is_active = (deactivated_at IS NULL)", name="deactivated_at_matches"),
        # Which scan discovered/deactivated it, so a scan's diff counts only its own changes
        # even when scans overlap (ADR 0027). NULL for user roots and pre-#20 rows. `use_alter`
        # because `scans` already points back at `assets`: the cycle must not block table order.
        ForeignKeyConstraint(
            ["first_seen_scan_id", "org_id"],
            ["scans.id", "scans.org_id"],
            ondelete="SET NULL (first_seen_scan_id)",
            use_alter=True,
        ),
        ForeignKeyConstraint(
            ["deactivated_by_scan_id", "org_id"],
            ["scans.id", "scans.org_id"],
            ondelete="SET NULL (deactivated_by_scan_id)",
            use_alter=True,
        ),
    )

    type: Mapped[AssetType] = mapped_column(_str_enum(AssetType, "asset_type"))
    value: Mapped[str] = mapped_column(String(MAX_URL_LENGTH))
    source: Mapped[AssetSource] = mapped_column(_str_enum(AssetSource, "asset_source"))
    parent_id: Mapped[UUID | None] = mapped_column(index=True)  # the root asset it was found under
    tags: Mapped[list[str]] = mapped_column(
        ARRAY(String(MAX_TAG_LENGTH)), default=list, server_default=text("'{}'")
    )
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    first_seen_scan_id: Mapped[UUID | None] = mapped_column(index=True)
    is_active: Mapped[bool] = mapped_column(server_default=text("true"))
    # When a scan found it gone; only sightings after this reactivate it.
    deactivated_at: Mapped[datetime | None]
    deactivated_by_scan_id: Mapped[UUID | None] = mapped_column(index=True)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )


class AssetRelation(TenantScoped, Base):
    """Directed edge in the asset graph, e.g. `www.example.com --resolves_to--> 192.0.2.1`."""

    __tablename__ = "asset_relations"
    __table_args__ = (
        UniqueConstraint("org_id", "from_asset_id", "to_asset_id", "kind"),
        ForeignKeyConstraint(
            ["from_asset_id", "org_id"], ["assets.id", "assets.org_id"], ondelete="CASCADE"
        ),
        ForeignKeyConstraint(
            ["to_asset_id", "org_id"], ["assets.id", "assets.org_id"], ondelete="CASCADE"
        ),
        CheckConstraint("from_asset_id <> to_asset_id", name="no_self_relation"),
    )

    from_asset_id: Mapped[UUID]
    to_asset_id: Mapped[UUID] = mapped_column(index=True)
    kind: Mapped[RelationKind] = mapped_column(_str_enum(RelationKind, "relation_kind"))
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]


class Verification(TenantScoped, Timestamps, Base):
    """One org's proof of control over a root domain, by a DNS TXT record (#14).

    A `subdomain` asset inherits its root's proof, so only roots get a row. Re-issuing the
    token resets the row to `pending`; `token` is public in DNS (shown in the UI), and
    `expires_at` bounds how long a verified proof counts without a fresh check.
    """

    __tablename__ = "verifications"
    __table_args__ = (
        UniqueConstraint("org_id", "asset_id"),
        _same_org_fk("asset_id", "assets"),
        # A revoked proof keeps its verified_at (it proved control once); a pending one can't
        # carry one, and pending is the only status a fresh token starts in.
        CheckConstraint("status <> 'pending' OR verified_at IS NULL", name="verified_at_matches"),
        Index("ix_verifications_status_expires_at", "status", "expires_at"),
    )

    asset_id: Mapped[UUID]
    method: Mapped[VerificationMethod] = mapped_column(
        _str_enum(VerificationMethod, "verification_method")
    )
    token: Mapped[str] = mapped_column(String(MAX_TOKEN_LENGTH))
    status: Mapped[VerificationStatus] = mapped_column(
        _str_enum(VerificationStatus, "verification_status")
    )
    verified_at: Mapped[datetime | None]
    last_checked_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    # When the next check is due: before `expires_at`, so a healthy proof is renewed in time.
    recheck_at: Mapped[datetime | None]
    # Consecutive lookups that failed (unreachable nameservers). Backs the re-check off so a
    # broken domain can't occupy every batch slot and starve the rest (ADR 0014).
    failed_attempts: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    retry_after: Mapped[datetime | None]


class Artifact(TenantScoped, Timestamps, Base):
    """An uploaded or fetched repo/binary, stored encrypted (#85, ADR 0028).

    The file at `storage_key` can only be decrypted with `key_envelope`, the per-artifact key
    wrapped by the app key. Deleting an artifact erases that key and keeps the row as the
    record; a cascade from its asset or org removes the row, and the key with it.
    """

    __tablename__ = "artifacts"
    __table_args__ = (
        _same_org_fk("asset_id", "assets"),
        UniqueConstraint("storage_key"),
        CheckConstraint("size_bytes >= 0", name="size_not_negative"),
        CheckConstraint(
            "(deleted_at IS NULL) = (key_envelope IS NOT NULL)", name="key_erased_on_delete"
        ),
        Index("ix_artifacts_delete_after", "delete_after"),  # the purge task's scan
    )

    asset_id: Mapped[UUID] = mapped_column(index=True)
    kind: Mapped[ArtifactKind] = mapped_column(_str_enum(ArtifactKind, "artifact_kind"))
    sha256: Mapped[str] = mapped_column(String(64))  # of the plaintext
    size_bytes: Mapped[int] = mapped_column(BigInteger)  # plaintext bytes
    storage_key: Mapped[str] = mapped_column(String(100))  # "{org_id}/{artifact_id}", server-built
    key_envelope: Mapped[bytes | None] = mapped_column(LargeBinary(61))
    delete_after: Mapped[datetime]
    deleted_at: Mapped[datetime | None]


class ScanSchedule(TenantScoped, Timestamps, Base):
    """When to next scan one root on its own; `enabled=False` keeps the saved preference."""

    __tablename__ = "scan_schedules"
    __table_args__ = (
        UniqueConstraint("org_id", "root_asset_id"),
        _same_org_fk("root_asset_id", "assets"),
        CheckConstraint("enabled = (next_run_at IS NOT NULL)", name="enabled_matches_due"),
        # The minute tick's partial scan: only enabled rows carry a due time.
        Index("ix_scan_schedules_due", "next_run_at", "id", postgresql_where=text("enabled")),
    )

    root_asset_id: Mapped[UUID]
    profile: Mapped[str] = mapped_column(String(50))  # validated in code, like Scan.profile
    frequency: Mapped[ScheduleFrequency] = mapped_column(_str_enum(ScheduleFrequency, "frequency"))
    next_run_at: Mapped[datetime | None]
    enabled: Mapped[bool]


class Scan(TenantScoped, Timestamps, Base):
    """One run of a scan profile against a root asset. `created_at` is when it was queued."""

    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("id", "org_id"),
        _same_org_fk("root_asset_id", "assets"),
        CheckConstraint("finished_at >= started_at", name="finished_after_started"),
        Index("ix_scans_root_asset_id_created_at", "root_asset_id", "created_at"),  # history
    )

    root_asset_id: Mapped[UUID]
    profile: Mapped[str] = mapped_column(String(50))  # e.g. "dns_passive"; validated in code
    status: Mapped[ScanStatus] = mapped_column(_str_enum(ScanStatus, "scan_status"))
    triggered_by: Mapped[ScanTrigger] = mapped_column(_str_enum(ScanTrigger, "scan_trigger"))
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    stats: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb")
    )
    ai_summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class Job(TenantScoped, Timestamps, Base):
    """One unit of background work: a pipeline stage, a scanner on one asset, or a check.

    `scan_id` is NULL for work that isn't part of a scan (ownership verification), so a job can
    be tracked and retried without inventing a `Scan`.
    """

    __tablename__ = "jobs"
    __table_args__ = (
        _same_org_fk_set_null("scan_id", "scans"),
        # Kept when the asset goes: the job is the scan's history.
        _same_org_fk_set_null("asset_id", "assets"),
        CheckConstraint("attempts >= 0", name="attempts_not_negative"),
        CheckConstraint("finished_at >= started_at", name="finished_after_started"),
    )

    scan_id: Mapped[UUID | None] = mapped_column(index=True)
    asset_id: Mapped[UUID | None] = mapped_column(index=True)
    stage: Mapped[str] = mapped_column(String(50))
    scanner: Mapped[str | None] = mapped_column(String(100))
    parameters: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    status: Mapped[JobStatus] = mapped_column(_str_enum(JobStatus, "job_status"))
    attempts: Mapped[int] = mapped_column(default=0, server_default=text("0"))
    error: Mapped[str | None] = mapped_column(String(2000))  # short and sanitized, no evidence
    celery_task_id: Mapped[str | None] = mapped_column(String(255))
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]


class Finding(TenantScoped, Timestamps, Base):
    """A normalized scanner result. One row per issue across scans: `(org_id, fingerprint)`.

    `fingerprint` is `domain.findings.finding_fingerprint(org_id, asset_id, rule_id, location)`.
    """

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("org_id", "fingerprint"),
        UniqueConstraint("id", "org_id"),
        _same_org_fk("asset_id", "assets"),
        # Pruning old scans must never delete findings.
        _same_org_fk_set_null("first_seen_scan_id", "scans"),
        _same_org_fk_set_null("last_seen_scan_id", "scans"),
        CheckConstraint("last_seen >= first_seen", name="last_seen_after_first_seen"),
        CheckConstraint("(status = 'fixed') = (fixed_at IS NOT NULL)", name="fixed_at_matches"),
        CheckConstraint(
            "(suppressed) = (suppression_reason IS NOT NULL)", name="suppression_reason_matches"
        ),
    )

    asset_id: Mapped[UUID] = mapped_column(index=True)
    first_seen_scan_id: Mapped[UUID | None] = mapped_column(index=True)
    last_seen_scan_id: Mapped[UUID | None] = mapped_column(index=True)
    rule_id: Mapped[str] = mapped_column(String(MAX_RULE_ID_LENGTH))
    fingerprint: Mapped[str] = mapped_column(String(FINGERPRINT_LENGTH))
    location: Mapped[str] = mapped_column(String(MAX_LOCATION_LENGTH), server_default="")
    # The scanner that last observed it (a `Job.scanner` name). NULL for rows written before
    # #20 or by a caller that didn't name one: those are never auto-fixed (ADR 0027).
    scanner: Mapped[str | None] = mapped_column(String(100))
    # SHA-256 of the last observed evidence set, empty set included, so a material change is an
    # O(1) comparison instead of loading the finding's evidence history (ADR 0027). NULL means
    # the baseline predates this column: the next observation records it without reopening.
    evidence_digest: Mapped[str | None] = mapped_column(String(FINGERPRINT_LENGTH))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(_str_enum(Severity, "severity"))
    confidence: Mapped[Confidence] = mapped_column(_str_enum(Confidence, "confidence"))
    status: Mapped[FindingStatus] = mapped_column(
        _str_enum(FindingStatus, "finding_status"), server_default=FindingStatus.OPEN.value
    )
    # The source itself declares this result ignored (a repository's `.gitleaksignore`, #217).
    # Distinct from the user's `accepted_risk`/`false_positive` status: it stays visible with its
    # reason and the user can still act on it.
    suppressed: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    suppression_reason: Mapped[str | None] = mapped_column(String(64))
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    # The fixing scan's start (ADR 0027), not wall-clock time: it orders fixes against scans.
    fixed_at: Mapped[datetime | None]
    remediation: Mapped[str] = mapped_column(Text, server_default="")
    references: Mapped[list[str]] = mapped_column(
        ARRAY(String(MAX_URL_LENGTH)), default=list, server_default=text("'{}'")
    )
    ai_triage: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class FindingObservation(TenantScoped, Base):
    """One finding seen by one scan: the per-scan set `Scan.stats` and the diff work from.

    `Finding.last_seen_scan_id` follows the latest observation, which overlapping scans can
    move; this row belongs to the scan that observed the finding, so a scan's own totals and
    fix/regress decisions never depend on that mutable pointer (ADR 0027).
    """

    __tablename__ = "finding_observations"
    __table_args__ = (
        UniqueConstraint("org_id", "scan_id", "finding_id"),
        _same_org_fk("scan_id", "scans"),
        _same_org_fk("finding_id", "findings"),
    )

    scan_id: Mapped[UUID] = mapped_column(index=True)
    finding_id: Mapped[UUID] = mapped_column(index=True)
    severity: Mapped[Severity] = mapped_column(_str_enum(Severity, "severity"))
    regressed: Mapped[bool] = mapped_column(default=False, server_default=text("false"))
    suppressed: Mapped[bool] = mapped_column(default=False, server_default=text("false"))


class Evidence(TenantScoped, Base):
    """What a human needs to confirm a finding: raw records, response snippets (size-capped)."""

    __tablename__ = "evidence"
    __table_args__ = (_same_org_fk("finding_id", "findings"),)

    finding_id: Mapped[UUID] = mapped_column(index=True)
    kind: Mapped[EvidenceKind] = mapped_column(_str_enum(EvidenceKind, "evidence_kind"))
    data: Mapped[dict[str, Any]] = mapped_column(JSONB)
    captured_at: Mapped[datetime]


class LLMUsage(TenantScoped, Base):
    """One finished `LLMProvider.complete()` call, successful or not (#23).

    Append-only, like `AuditLog`. Counts and labels only: never the prompt, the reply, the key
    or the base URL. Failed calls get a row too, since they spent tokens; #24's monthly cap
    sums the `instance` rows of each org.
    """

    __tablename__ = "llm_usage"
    __table_args__ = (
        CheckConstraint("input_tokens >= 0", name="input_tokens_not_negative"),
        CheckConstraint("output_tokens >= 0", name="output_tokens_not_negative"),
        CheckConstraint("estimated_cost_usd >= 0", name="estimated_cost_not_negative"),
        CheckConstraint("latency_ms >= 0", name="latency_ms_not_negative"),
        CheckConstraint("success = (error_type IS NULL)", name="error_type_matches"),
        CheckConstraint(
            "code_snippet_count IS NULL OR code_snippet_count >= 0",
            name="code_snippet_count_not_negative",
        ),
        CheckConstraint(
            "code_snippet_chars IS NULL OR code_snippet_chars >= 0",
            name="code_snippet_chars_not_negative",
        ),
        CheckConstraint(
            "redaction_count IS NULL OR redaction_count >= 0", name="redaction_count_not_negative"
        ),
        Index("ix_llm_usage_org_id_created_at", "org_id", "created_at"),  # monthly sums
    )

    provider: Mapped[ProviderKind] = mapped_column(_str_enum(ProviderKind, "llm_provider"))
    model: Mapped[str] = mapped_column(String(200))
    purpose: Mapped[str] = mapped_column(String(50))  # what the call was for, e.g. "triage"
    key_source: Mapped[KeySource] = mapped_column(_str_enum(KeySource, "llm_key_source"))
    input_tokens: Mapped[int]
    output_tokens: Mapped[int]
    # False when the backend sent no counts: the zeros above are then unknown, not free.
    usage_reported: Mapped[bool]
    # Fixed when the call is recorded, so later price changes don't rewrite history.
    estimated_cost_usd: Mapped[Decimal | None] = mapped_column(Numeric(12, 6))
    latency_ms: Mapped[int | None]  # NULL for failed calls
    success: Mapped[bool]
    error_type: Mapped[str | None] = mapped_column(String(50))  # error class name, no message
    # Code triage only (ADR 0037): counts of what left the process, never the content. NULL for
    # calls that sent no code-derived data.
    code_snippet_count: Mapped[int | None]
    code_snippet_chars: Mapped[int | None]
    redaction_count: Mapped[int | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class OrgSettings(TenantScoped, Timestamps, Base):
    """Per-org LLM provider configuration and monthly token budget (#24).

    `api_key_ciphertext` is encrypted with `SecretCipher` (`APP_ENCRYPTION_KEY`, purpose
    `b"org_api_key"`, AAD = `org_id.bytes`); only the last 4 characters are stored alongside it
    for masked display.
    """

    __tablename__ = "org_settings"
    __table_args__ = (
        UniqueConstraint("org_id"),
        CheckConstraint(
            "monthly_token_budget IS NULL OR monthly_token_budget >= 0",
            name="monthly_token_budget_not_negative",
        ),
        CheckConstraint(
            "(api_key_ciphertext IS NULL) = (api_key_last4 IS NULL)",
            name="api_key_last4_matches",
        ),
    )

    ai_enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    provider: Mapped[ProviderKind] = mapped_column(
        _str_enum(ProviderKind, "llm_provider"),
        default=ProviderKind.ANTHROPIC,
        server_default=ProviderKind.ANTHROPIC.value,
    )
    model: Mapped[str | None] = mapped_column(String(200))
    base_url: Mapped[str | None] = mapped_column(String(MAX_URL_LENGTH))
    api_key_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary(512))
    api_key_last4: Mapped[str | None] = mapped_column(String(4))
    monthly_token_budget: Mapped[int | None] = mapped_column(BigInteger)
    # ADR 0037: send redacted code snippets with code findings. Off unless an admin opts in.
    ai_code_snippets: Mapped[bool] = mapped_column(default=False, server_default=text("false"))


class OrgExposureSummary(TenantScoped, Timestamps, Base):
    """Latest validated org-level AI exposure summary and cross-module risk chains (#111)."""

    __tablename__ = "org_exposure_summaries"
    __table_args__ = (UniqueConstraint("org_id"),)

    graph_digest: Mapped[str] = mapped_column(String(64))
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB)


class NotificationPreference(TenantScoped, Timestamps, Base):
    """Per-user email notification preferences within an org (#28)."""

    __tablename__ = "notification_preferences"
    __table_args__ = (UniqueConstraint("org_id", "user_id"),)

    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    email_enabled: Mapped[bool] = mapped_column(default=True, server_default=text("true"))
    min_severity: Mapped[Severity] = mapped_column(
        _str_enum(Severity, "severity"),
        default=Severity.HIGH,
        server_default=Severity.HIGH.value,
    )


class NotificationDelivery(TenantScoped, Base):
    """Records one sent scan digest email per `(org, scan, user)` to prevent duplicates (#28)."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (
        UniqueConstraint("org_id", "scan_id", "user_id"),
        _same_org_fk("scan_id", "scans"),
    )

    scan_id: Mapped[UUID] = mapped_column(index=True)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    sent_at: Mapped[datetime] = mapped_column(server_default=func.now())


class GitHubInstallation(TenantScoped, Timestamps, Base):
    """One organization's connected GitHub App installation (#90).

    Never stores installation access tokens: tokens are minted on demand per job via
    `services.github_app.mint_repo_fetch_token` and held in memory only.
    """

    __tablename__ = "github_installations"
    __table_args__ = (
        UniqueConstraint("installation_id"),
        CheckConstraint("installation_id > 0", name="installation_id_positive"),
        CheckConstraint(
            "(status = 'uninstalled') = (uninstalled_at IS NOT NULL)",
            name="uninstalled_at_matches",
        ),
    )

    installation_id: Mapped[int] = mapped_column(BigInteger)
    account: Mapped[str] = mapped_column(String(MAX_GITHUB_ACCOUNT_LENGTH))
    account_type: Mapped[str] = mapped_column(String(MAX_GITHUB_ACCOUNT_TYPE_LENGTH))
    status: Mapped[InstallationStatus] = mapped_column(
        _str_enum(InstallationStatus, "github_installation_status"),
        default=InstallationStatus.ACTIVE,
        server_default=InstallationStatus.ACTIVE.value,
    )
    uninstalled_at: Mapped[datetime | None]


class GitHubWebhookDelivery(TenantScoped, Timestamps, Base):
    """A delivery claimed atomically with its state change."""

    __tablename__ = "github_webhook_deliveries"
    __table_args__ = (UniqueConstraint("org_id", "delivery_id"),)

    delivery_id: Mapped[UUID]


class GitHubPendingRescan(TenantScoped, Timestamps, Base):
    """The next eligible push and any committed fetch awaiting broker publication."""

    __tablename__ = "github_pending_rescans"
    __table_args__ = (
        UniqueConstraint("org_id", "asset_id"),
        Index("ix_github_pending_rescans_due_at", "due_at"),
    )

    asset_id: Mapped[UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    installation_id: Mapped[int] = mapped_column(BigInteger)
    ref: Mapped[str] = mapped_column(Text)
    due_at: Mapped[datetime | None]
    publish_job_id: Mapped[UUID | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))


class VulnCve(Timestamps, Base):
    """Global CVE reference catalog synced from NVD, CISA KEV, and FIRST EPSS (#74).

    Explicitly NOT tenant-scoped (exception to the `org_id` rule, ADR 0006): holds public
    vulnerability reference metadata shared read-only across all organizations and never
    contains tenant data.
    """

    __tablename__ = "vuln_cves"
    __table_args__ = (
        CheckConstraint(
            "cvss_v3_score IS NULL OR (cvss_v3_score >= 0 AND cvss_v3_score <= 10)",
            name="cvss_v3_range",
        ),
        CheckConstraint(
            "cvss_v4_score IS NULL OR (cvss_v4_score >= 0 AND cvss_v4_score <= 10)",
            name="cvss_v4_range",
        ),
        CheckConstraint(
            "epss_score IS NULL OR (epss_score >= 0 AND epss_score <= 1)",
            name="epss_score_range",
        ),
        CheckConstraint(
            "epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1)",
            name="epss_percentile_range",
        ),
    )

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="", server_default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    cvss_v3_score: Mapped[float | None]
    cvss_v3_vector: Mapped[str | None] = mapped_column(String(128))
    cvss_v4_score: Mapped[float | None]
    cvss_v4_vector: Mapped[str | None] = mapped_column(String(160))
    in_kev: Mapped[bool] = mapped_column(default=False, server_default=text("false"), index=True)
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    epss_score: Mapped[float | None]
    epss_percentile: Mapped[float | None]


class VulnCpeRange(UUIDPrimaryKey, Base):
    """Global affected-product CPE version range linked to a `VulnCve` (#74).

    Explicitly NOT tenant-scoped (read-only global reference data).
    """

    __tablename__ = "vuln_cpe_ranges"
    __table_args__ = (Index("ix_vuln_cpe_ranges_vendor_product", "vendor", "product"),)

    cve_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("vuln_cves.cve_id", ondelete="CASCADE"), index=True
    )
    vendor: Mapped[str] = mapped_column(String(128))
    product: Mapped[str] = mapped_column(String(128))
    exact_version: Mapped[str | None] = mapped_column(String(128))
    version_start_including: Mapped[str | None] = mapped_column(String(128))
    version_start_excluding: Mapped[str | None] = mapped_column(String(128))
    version_end_including: Mapped[str | None] = mapped_column(String(128))
    version_end_excluding: Mapped[str | None] = mapped_column(String(128))


class VulnSyncState(Timestamps, Base):
    """Per-feed sync cursors for NVD, CISA KEV, and FIRST EPSS (#74).

    Explicitly NOT tenant-scoped (instance-wide background sync state).
    """

    __tablename__ = "vuln_sync_state"

    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cursor_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cursor_tag: Mapped[str | None] = mapped_column(String(128))
    records_processed: Mapped[int] = mapped_column(default=0, server_default=text("0"))
