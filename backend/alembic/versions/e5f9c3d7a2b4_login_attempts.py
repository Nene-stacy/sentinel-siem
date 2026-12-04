"""login attempts, for sign-in lockout

Revision ID: e5f9c3d7a2b4
Revises: d4e8b2c6f1a3
Create Date: 2026-11-29 10:50:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "e5f9c3d7a2b4"
down_revision: Union[str, Sequence[str], None] = "d4e8b2c6f1a3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "login_attempts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("ip_address", sa.String(length=45), nullable=True),
        sa.Column("succeeded", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_login_attempts_email_created",
        "login_attempts",
        ["email", "created_at"],
    )
    op.create_index(
        "ix_login_attempts_ip_created",
        "login_attempts",
        ["ip_address", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_login_attempts_ip_created", table_name="login_attempts")
    op.drop_index("ix_login_attempts_email_created", table_name="login_attempts")
    op.drop_table("login_attempts")
