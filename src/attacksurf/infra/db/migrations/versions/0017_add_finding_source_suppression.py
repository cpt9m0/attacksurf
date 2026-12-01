"""Add finding source suppression (`.gitleaksignore`, #217)

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-01 16:10:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0017"
down_revision: str | Sequence[str] | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("suppressed", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.add_column("findings", sa.Column("suppression_reason", sa.String(length=64), nullable=True))
    op.add_column(
        "finding_observations",
        sa.Column("suppressed", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.create_check_constraint(
        op.f("ck_findings_suppression_reason_matches"),
        "findings",
        "(suppressed) = (suppression_reason IS NOT NULL)",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_findings_suppression_reason_matches"), "findings", type_="check")
    op.drop_column("finding_observations", "suppressed")
    op.drop_column("findings", "suppression_reason")
    op.drop_column("findings", "suppressed")
