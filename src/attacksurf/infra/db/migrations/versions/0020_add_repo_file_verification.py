"""Allow the `repo_file` ownership verification method (#89).

Revision ID: 0020
Revises: 0019
"""

from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None

_TABLE = "verifications"
_NAME = "ck_verifications_verification_method"


def upgrade() -> None:
    op.drop_constraint(op.f(_NAME), _TABLE, type_="check")
    op.create_check_constraint(op.f(_NAME), _TABLE, "method IN ('dns_txt', 'repo_file')")


def downgrade() -> None:
    # The older model cannot represent repository proofs; their repos fall back to unverified.
    op.execute("DELETE FROM verifications WHERE method = 'repo_file'")
    op.drop_constraint(op.f(_NAME), _TABLE, type_="check")
    op.create_check_constraint(op.f(_NAME), _TABLE, "method IN ('dns_txt')")
