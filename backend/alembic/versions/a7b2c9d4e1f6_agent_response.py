"""agent response: signed commands and per-device response mode

Revision ID: a7b2c9d4e1f6
Revises: f6a1d4e8b3c5
Create Date: 2026-11-29 15:00:00.000000
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a7b2c9d4e1f6"
down_revision: Union[str, Sequence[str], None] = "f6a1d4e8b3c5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "data_sources",
        sa.Column("response_mode", sa.String(length=10), nullable=False, server_default="off"),
    )

    op.create_table(
        "agent_commands",
        sa.Column("id", sa.String(length=40), primary_key=True),
        sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("data_source_id", sa.Integer(), sa.ForeignKey("data_sources.id", ondelete="CASCADE"), nullable=False),
        sa.Column("response_action_id", sa.Integer(), sa.ForeignKey("response_actions.id", ondelete="SET NULL"), nullable=True),
        sa.Column("action", sa.String(length=40), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("signature", sa.String(length=200), nullable=False),
        sa.Column("dry_run", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="PENDING"),
        sa.Column("undo_of", sa.String(length=40), nullable=True),
        sa.Column("undone_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_index("ix_agent_commands_tenant_id", "agent_commands", ["tenant_id"])
    op.create_index("ix_agent_commands_data_source_id", "agent_commands", ["data_source_id"])
    op.create_index("ix_agent_commands_response_action_id", "agent_commands", ["response_action_id"])
    op.create_index("ix_agent_commands_status", "agent_commands", ["status"])


def downgrade() -> None:
    op.drop_index("ix_agent_commands_status", table_name="agent_commands")
    op.drop_index("ix_agent_commands_response_action_id", table_name="agent_commands")
    op.drop_index("ix_agent_commands_data_source_id", table_name="agent_commands")
    op.drop_index("ix_agent_commands_tenant_id", table_name="agent_commands")
    op.drop_table("agent_commands")
    op.drop_column("data_sources", "response_mode")
