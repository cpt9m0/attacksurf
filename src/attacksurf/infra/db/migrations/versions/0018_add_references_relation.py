"""Allow static REFERENCES edges in the asset graph.

Revision ID: 0018
Revises: 0017
"""

from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None

_TABLE = "asset_relations"
_NAME = "ck_asset_relations_relation_kind"
_PRIOR_KINDS = "'resolves_to', 'cname_to', 'subdomain_of', 'serves'"


def upgrade() -> None:
    op.drop_constraint(op.f(_NAME), _TABLE, type_="check")
    op.create_check_constraint(op.f(_NAME), _TABLE, f"kind IN ({_PRIOR_KINDS}, 'references')")


def downgrade() -> None:
    # The older model cannot represent these edges; endpoints and findings remain intact.
    op.execute("DELETE FROM asset_relations WHERE kind = 'references'")
    op.drop_constraint(op.f(_NAME), _TABLE, type_="check")
    op.create_check_constraint(op.f(_NAME), _TABLE, f"kind IN ({_PRIOR_KINDS})")
