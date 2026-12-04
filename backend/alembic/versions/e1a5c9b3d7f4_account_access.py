"""one-time links for joining SEER and resetting a password

Revision ID: e1a5c9b3d7f4
Revises: d9e4a1c7f3b2
Create Date: 2026-12-01 01:55:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "e1a5c9b3d7f4"
down_revision: Union[str, Sequence[str], None] = "d9e4a1c7f3b2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("token_version", sa.Integer(), nullable=False, server_default="0"),
    )

    op.create_table(
        "account_tokens",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("purpose", sa.String(length=10), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_account_tokens_hash", "account_tokens", ["token_hash"], unique=True)
    op.create_index(
        "ix_account_tokens_user_created",
        "account_tokens",
        ["user_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_account_tokens_user_created", table_name="account_tokens")
    op.drop_index("ix_account_tokens_hash", table_name="account_tokens")
    op.drop_table("account_tokens")
    op.drop_column("users", "token_version")
