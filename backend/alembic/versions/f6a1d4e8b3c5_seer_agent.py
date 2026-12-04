"""SEER agent: heartbeat, host info and software inventory on data sources

Revision ID: f6a1d4e8b3c5
Revises: e5f9c3d7a2b4
Create Date: 2026-11-29 12:00:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "f6a1d4e8b3c5"
down_revision: Union[str, Sequence[str], None] = "e5f9c3d7a2b4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "data_sources",
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("data_sources", sa.Column("agent_info", sa.JSON(), nullable=True))
    op.add_column("data_sources", sa.Column("inventory", sa.JSON(), nullable=True))
    op.add_column(
        "data_sources",
        sa.Column("inventory_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("data_sources", "inventory_at")
    op.drop_column("data_sources", "inventory")
    op.drop_column("data_sources", "agent_info")
    op.drop_column("data_sources", "last_heartbeat_at")
