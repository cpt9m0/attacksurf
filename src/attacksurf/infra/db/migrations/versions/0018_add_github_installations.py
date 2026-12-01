"""Add github_installations table (#90)

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-01 20:45:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018"
down_revision: str | Sequence[str] | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "github_installations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("installation_id", sa.BigInteger(), nullable=False),
        sa.Column("account", sa.String(length=200), nullable=False),
        sa.Column("account_type", sa.String(length=32), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "active",
                "suspended",
                "uninstalled",
                name="github_installation_status",
                native_enum=False,
                create_constraint=False,
                length=20,
            ),
            server_default="active",
            nullable=False,
        ),
        sa.Column("uninstalled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('active', 'suspended', 'uninstalled')",
            name=op.f("ck_github_installations_github_installation_status"),
        ),
        sa.CheckConstraint(
            "installation_id > 0",
            name=op.f("ck_github_installations_installation_id_positive"),
        ),
        sa.CheckConstraint(
            "(status = 'uninstalled') = (uninstalled_at IS NOT NULL)",
            name=op.f("ck_github_installations_uninstalled_at_matches"),
        ),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["orgs.id"],
            name=op.f("fk_github_installations_org_id_orgs"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_github_installations")),
        sa.UniqueConstraint(
            "installation_id", name=op.f("uq_github_installations_installation_id")
        ),
    )
    op.create_index(
        op.f("ix_github_installations_org_id"), "github_installations", ["org_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_github_installations_org_id"), table_name="github_installations")
    op.drop_table("github_installations")
