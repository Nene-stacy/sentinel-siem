"""add organization integration configs

Revision ID: 3db0e8c9b9f1
Revises: f990cb23ecd5
Create Date: 2026-11-28 10:38:30.883924
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "3db0e8c9b9f1"
down_revision: Union[str, Sequence[str], None] = "f990cb23ecd5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    op.create_table(
        "integration_configs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("organization_id", sa.Integer(), nullable=False),
        sa.Column("provider", sa.String(length=50), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("base_url", sa.String(length=500), nullable=False),
        sa.Column("username", sa.String(length=255), nullable=True),
        sa.Column("encrypted_secret", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id",
            "provider",
            "name",
            name="uq_integration_config_org_provider_name",
        ),
    )

    op.create_index(
        op.f("ix_integration_configs_organization_id"),
        "integration_configs",
        ["organization_id"],
        unique=False,
    )

    op.create_index(
        op.f("ix_integration_configs_provider"),
        "integration_configs",
        ["provider"],
        unique=False,
    )

def downgrade() -> None:
    op.drop_index(
        op.f("ix_integration_configs_provider"),
        table_name="integration_configs",
    )
    op.drop_index(
        op.f("ix_integration_configs_organization_id"),
        table_name="integration_configs",
    )
    op.drop_table("integration_configs")