"""Create the events table before adding tenant ownership.

Revision ID: 4c15ab8e31a2
Revises: 1151f414767c
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "4c15ab8e31a2"
down_revision: Union[str, Sequence[str], None] = "1151f414767c"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the initial events table."""

    op.create_table(
        "events",
        sa.Column(
            "id",
            sa.Integer(),
            autoincrement=True,
            nullable=False,
        ),
        sa.Column(
            "timestamp",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "source",
            sa.String(length=50),
            nullable=False,
        ),
        sa.Column(
            "event_type",
            sa.String(length=100),
            nullable=False,
        ),
        sa.Column(
            "severity",
            sa.Integer(),
            nullable=False,
        ),
        sa.Column(
            "source_ip",
            sa.String(length=45),
            nullable=True,
        ),
        sa.Column(
            "destination_ip",
            sa.String(length=45),
            nullable=True,
        ),
        sa.Column(
            "username",
            sa.String(length=255),
            nullable=True,
        ),
        sa.Column(
            "message",
            sa.Text(),
            nullable=True,
        ),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    """Remove the events table."""

    op.drop_table("events")
