"""Opt-in active testing for web targets

Revision ID: d7e2f9a4b8c1
Revises: c5d9b2e7a3f1
Create Date: 2026-12-02

"""

from alembic import op
import sqlalchemy as sa


revision = "d7e2f9a4b8c1"
down_revision = "c5d9b2e7a3f1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "vulnerability_targets",
        sa.Column(
            "active_testing",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )


def downgrade() -> None:
    op.drop_column("vulnerability_targets", "active_testing")
