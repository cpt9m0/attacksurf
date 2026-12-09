"""Persist GitHub delivery claims and pending push rescans."""

import sqlalchemy as sa
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def _create_scan_trigger(values: str) -> None:
    op.create_check_constraint(
        op.f("ck_scans_scan_trigger"), "scans", f"triggered_by IN ({values})"
    )


def upgrade() -> None:
    op.drop_constraint(op.f("ck_scans_scan_trigger"), "scans", type_="check")
    _create_scan_trigger("'user', 'schedule', 'webhook'")
    op.create_table(
        "github_webhook_deliveries",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "org_id", sa.Uuid(), sa.ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("delivery_id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("org_id", "delivery_id"),
    )
    op.create_index(
        op.f("ix_github_webhook_deliveries_org_id"), "github_webhook_deliveries", ["org_id"]
    )
    op.create_table(
        "github_pending_rescans",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "org_id", sa.Uuid(), sa.ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "asset_id", sa.Uuid(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("installation_id", sa.BigInteger(), nullable=False),
        sa.Column("ref", sa.Text(), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True)),
        sa.Column("publish_job_id", sa.Uuid(), sa.ForeignKey("jobs.id", ondelete="SET NULL")),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("org_id", "asset_id"),
    )
    op.create_index(op.f("ix_github_pending_rescans_org_id"), "github_pending_rescans", ["org_id"])
    op.create_index("ix_github_pending_rescans_due_at", "github_pending_rescans", ["due_at"])


def downgrade() -> None:
    op.drop_table("github_pending_rescans")
    op.drop_table("github_webhook_deliveries")
    op.drop_constraint(op.f("ck_scans_scan_trigger"), "scans", type_="check")
    op.execute("UPDATE scans SET triggered_by = 'schedule' WHERE triggered_by = 'webhook'")
    _create_scan_trigger("'user', 'schedule'")
