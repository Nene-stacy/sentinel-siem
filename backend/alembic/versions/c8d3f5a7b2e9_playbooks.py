"""playbooks and playbook runs

Revision ID: c8d3f5a7b2e9
Revises: a7b2c9d4e1f6
Create Date: 2026-11-30 20:40:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "c8d3f5a7b2e9"
down_revision: Union[str, Sequence[str], None] = "a7b2c9d4e1f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "playbooks",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("rule_name", sa.String(length=255), nullable=False, server_default="*"),
        sa.Column("minimum_severity", sa.Integer(), nullable=False, server_default="4"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.Column("verify_minutes", sa.Integer(), nullable=False, server_default="10"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_playbook_tenant_name"),
    )
    op.create_index("ix_playbooks_tenant_id", "playbooks", ["tenant_id"])

    op.create_table(
        "playbook_runs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("playbook_id", sa.Integer(), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="RUNNING"),
        sa.Column("step_index", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("step_results", sa.JSON(), nullable=False),
        sa.Column("subject_kind", sa.String(length=20), nullable=True),
        sa.Column("subject_value", sa.String(length=255), nullable=True),
        sa.Column("steps_finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verify_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("outcome", sa.Text(), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"]),
        sa.ForeignKeyConstraint(["playbook_id"], ["playbooks.id"]),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_playbook_runs_tenant_id", "playbook_runs", ["tenant_id"])
    op.create_index("ix_playbook_runs_playbook_id", "playbook_runs", ["playbook_id"])
    op.create_index("ix_playbook_runs_alert_id", "playbook_runs", ["alert_id"])
    op.create_index("ix_playbook_runs_status", "playbook_runs", ["status"])

    # The verification sweep looks for due runs, so it reads this index
    # rather than every run ever recorded.
    op.create_index(
        "ix_playbook_runs_verify_after",
        "playbook_runs",
        ["verify_after"],
    )

    # A playbook run is tied to one alert: re-running the same playbook for
    # the same alert would repeat the same actions.
    op.create_index(
        "ix_playbook_runs_playbook_alert",
        "playbook_runs",
        ["playbook_id", "alert_id"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("ix_playbook_runs_playbook_alert", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_verify_after", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_status", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_alert_id", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_playbook_id", table_name="playbook_runs")
    op.drop_index("ix_playbook_runs_tenant_id", table_name="playbook_runs")
    op.drop_table("playbook_runs")

    op.drop_index("ix_playbooks_tenant_id", table_name="playbooks")
    op.drop_table("playbooks")
