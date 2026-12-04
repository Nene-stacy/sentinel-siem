"""device verification: link events to devices, record connection tests

Revision ID: d4e8b2c6f1a3
Revises: c3f1a9d2e7b4
Create Date: 2026-11-28 23:30:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "d4e8b2c6f1a3"
down_revision: Union[str, Sequence[str], None] = "c3f1a9d2e7b4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "data_sources",
        sa.Column("last_test_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "data_sources",
        sa.Column("last_test_ip", sa.String(length=45), nullable=True),
    )
    op.add_column(
        "data_sources",
        sa.Column("last_seen_ip", sa.String(length=45), nullable=True),
    )

    op.add_column(
        "events",
        sa.Column("data_source_id", sa.Integer(), nullable=True),
    )
    op.create_foreign_key(
        "fk_events_data_source_id",
        "events",
        "data_sources",
        ["data_source_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_events_data_source_id", "events", ["data_source_id"])


def downgrade() -> None:
    op.drop_index("ix_events_data_source_id", table_name="events")
    op.drop_constraint("fk_events_data_source_id", "events", type_="foreignkey")
    op.drop_column("events", "data_source_id")
    op.drop_column("data_sources", "last_seen_ip")
    op.drop_column("data_sources", "last_test_ip")
    op.drop_column("data_sources", "last_test_at")
