"""Add the code-snippet opt-in and code triage usage counts (#99, ADR 0037).

Revision ID: 0023
Revises: 0022
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023"
down_revision: str | Sequence[str] | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_USAGE_COUNTS = ("code_snippet_count", "code_snippet_chars", "redaction_count")


def upgrade() -> None:
    op.add_column(
        "org_settings",
        sa.Column("ai_code_snippets", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    for column in _USAGE_COUNTS:
        op.add_column("llm_usage", sa.Column(column, sa.Integer(), nullable=True))
        op.create_check_constraint(
            op.f(f"ck_llm_usage_{column}_not_negative"),
            "llm_usage",
            f"{column} IS NULL OR {column} >= 0",
        )


def downgrade() -> None:
    for column in reversed(_USAGE_COUNTS):
        op.drop_constraint(op.f(f"ck_llm_usage_{column}_not_negative"), "llm_usage", type_="check")
        op.drop_column("llm_usage", column)
    op.drop_column("org_settings", "ai_code_snippets")
