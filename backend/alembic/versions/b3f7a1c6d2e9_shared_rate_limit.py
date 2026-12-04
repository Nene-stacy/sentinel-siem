"""Shared rate limit counters

Revision ID: b3f7a1c6d2e9
Revises: a7e2c9d4f1b8
Create Date: 2026-12-01

"""

from alembic import op
import sqlalchemy as sa


revision = "b3f7a1c6d2e9"
down_revision = "a7e2c9d4f1b8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Only written when SEER runs more than one API process. The primary
    # key is what serialises two processes counting the same sender.
    op.create_table(
        "rate_limit_buckets",
        sa.Column("credential_id", sa.Integer(), nullable=False),
        sa.Column("window_start", sa.BigInteger(), nullable=False),
        sa.Column("hits", sa.Integer(), nullable=False, server_default="0"),
        sa.PrimaryKeyConstraint("credential_id", "window_start"),
    )
    op.create_index(
        "ix_rate_limit_buckets_window", "rate_limit_buckets", ["window_start"]
    )


def downgrade() -> None:
    op.drop_index("ix_rate_limit_buckets_window", table_name="rate_limit_buckets")
    op.drop_table("rate_limit_buckets")
