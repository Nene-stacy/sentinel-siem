"""Credentialed scanning and out-of-band callbacks

Revision ID: e8c3a1f7d6b2
Revises: d7e2f9a4b8c1
Create Date: 2026-12-03

"""

from alembic import op
import sqlalchemy as sa


revision = "e8c3a1f7d6b2"
down_revision = "d7e2f9a4b8c1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "vulnerability_targets",
        sa.Column("auth_secrets", sa.Text(), nullable=True),
    )
    op.create_table(
        "oob_callbacks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token", sa.String(length=64), nullable=False),
        sa.Column("hit_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("detail", sa.String(length=300), nullable=True),
        sa.Column("tenant_id", sa.Integer(), nullable=True),
        sa.Column("target_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_oob_callbacks_token", "oob_callbacks", ["token"], unique=True)
    op.create_index("ix_oob_callbacks_tenant_id", "oob_callbacks", ["tenant_id"])
    op.create_index("ix_oob_callbacks_target_id", "oob_callbacks", ["target_id"])


def downgrade() -> None:
    op.drop_index("ix_oob_callbacks_target_id", table_name="oob_callbacks")
    op.drop_index("ix_oob_callbacks_tenant_id", table_name="oob_callbacks")
    op.drop_index("ix_oob_callbacks_token", table_name="oob_callbacks")
    op.drop_table("oob_callbacks")
    op.drop_column("vulnerability_targets", "auth_secrets")
