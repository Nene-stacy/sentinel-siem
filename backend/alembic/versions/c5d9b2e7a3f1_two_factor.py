"""Two-step sign-in

Revision ID: c5d9b2e7a3f1
Revises: b3f7a1c6d2e9
Create Date: 2026-12-01

"""

from alembic import op
import sqlalchemy as sa


revision = "c5d9b2e7a3f1"
down_revision = "b3f7a1c6d2e9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_secret", sa.String(length=64), nullable=True))
    op.add_column(
        "users",
        sa.Column("totp_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    # Hashes only. A copy of this table cannot be used to sign in.
    op.add_column("users", sa.Column("totp_backup_codes", sa.JSON(), nullable=True))
    op.add_column(
        "users",
        sa.Column("totp_confirmed_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("users", "totp_confirmed_at")
    op.drop_column("users", "totp_backup_codes")
    op.drop_column("users", "totp_enabled")
    op.drop_column("users", "totp_secret")
