"""notification recipients, delivery log, and the AI reading of an alert

Revision ID: d9e4a1c7f3b2
Revises: c8d3f5a7b2e9
Create Date: 2026-12-01 00:55:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "d9e4a1c7f3b2"
down_revision: Union[str, Sequence[str], None] = "c8d3f5a7b2e9"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("ai_recommendation", sa.JSON(), nullable=True))

    op.create_table(
        "notification_recipients",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=True),
        sa.Column("phone", sa.String(length=32), nullable=True),
        sa.Column("minimum_severity", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("on_alert", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("on_approval", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "email IS NOT NULL OR phone IS NOT NULL",
            name="ck_recipient_has_an_address",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_notification_recipients_tenant_id",
        "notification_recipients",
        ["tenant_id"],
    )

    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("recipient_id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("channel", sa.String(length=10), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.Column("response_action_id", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(
            ["recipient_id"], ["notification_recipients.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"]),
        sa.ForeignKeyConstraint(["response_action_id"], ["response_actions.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_notification_deliveries_tenant_id",
        "notification_deliveries",
        ["tenant_id"],
    )
    op.create_index(
        "ix_notification_deliveries_created_at",
        "notification_deliveries",
        ["created_at"],
    )
    op.create_index(
        "ix_notification_deliveries_recipient_created",
        "notification_deliveries",
        ["recipient_id", "created_at"],
    )
    op.create_index(
        "ix_notification_deliveries_subject",
        "notification_deliveries",
        ["recipient_id", "kind", "alert_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_notification_deliveries_subject", table_name="notification_deliveries")
    op.drop_index(
        "ix_notification_deliveries_recipient_created",
        table_name="notification_deliveries",
    )
    op.drop_index(
        "ix_notification_deliveries_created_at", table_name="notification_deliveries"
    )
    op.drop_index(
        "ix_notification_deliveries_tenant_id", table_name="notification_deliveries"
    )
    op.drop_table("notification_deliveries")

    op.drop_index(
        "ix_notification_recipients_tenant_id", table_name="notification_recipients"
    )
    op.drop_table("notification_recipients")

    op.drop_column("alerts", "ai_recommendation")
