
"""Add rule name to response policies.

Revision ID: f990cb23ecd5
Revises: 84b634e034b8
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "f990cb23ecd5"
down_revision: Union[str, Sequence[str], None] = "84b634e034b8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "response_policies",
        sa.Column(
            "rule_name",
            sa.String(length=255),
            nullable=False,
            server_default="*",
        ),
    )


def downgrade() -> None:
    op.drop_column("response_policies", "rule_name")
