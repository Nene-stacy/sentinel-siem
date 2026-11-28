
"""Create response management tables.

Revision ID: 84b634e034b8
Revises: 7931e2962507
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "84b634e034b8"
down_revision: Union[str, Sequence[str], None] = "7931e2962507"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Create the main response record first because approvals
    # reference this table.

    op.create_table(
        "response_actions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.Integer(),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column(
            "alert_id",
            sa.Integer(),
            sa.ForeignKey("alerts.id"),
            nullable=False,
        ),
        sa.Column(
            "incident_id",
            sa.Integer(),
            sa.ForeignKey("incidents.id"),
            nullable=True,
        ),
        sa.Column("action_name", sa.String(100), nullable=False),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column(
            "status",
            sa.String(30),
            nullable=False,
            server_default="PENDING_APPROVAL",
        ),
        sa.Column(
            "parameters",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column(
            "requested_by",
            sa.Integer(),
            sa.ForeignKey("users.id"),
            nullable=True,
        ),
        sa.Column(
            "approved_by",
            sa.Integer(),
            sa.ForeignKey("users.id"),
            nullable=True,
        ),
        sa.Column("execution_result", sa.JSON(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_index(
        "ix_response_actions_id",
        "response_actions",
        ["id"],
    )
    op.create_index(
        "ix_response_actions_tenant_id",
        "response_actions",
        ["tenant_id"],
    )
    op.create_index(
        "ix_response_actions_alert_id",
        "response_actions",
        ["alert_id"],
    )
    op.create_index(
        "ix_response_actions_incident_id",
        "response_actions",
        ["incident_id"],
    )
    op.create_index(
        "ix_response_actions_action_name",
        "response_actions",
        ["action_name"],
    )
    op.create_index(
        "ix_response_actions_source",
        "response_actions",
        ["source"],
    )
    op.create_index(
        "ix_response_actions_status",
        "response_actions",
        ["status"],
    )

    # Record every approval decision separately.
    op.create_table(
        "response_approvals",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.Integer(),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column(
            "response_action_id",
            sa.Integer(),
            sa.ForeignKey("response_actions.id"),
            nullable=False,
        ),
        sa.Column(
            "reviewer_id",
            sa.Integer(),
            sa.ForeignKey("users.id"),
            nullable=False,
        ),
        sa.Column("decision", sa.String(20), nullable=False),
        sa.Column("comments", sa.Text(), nullable=True),
        sa.Column(
            "decided_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_index(
        "ix_response_approvals_id",
        "response_approvals",
        ["id"],
    )
    op.create_index(
        "ix_response_approvals_tenant_id",
        "response_approvals",
        ["tenant_id"],
    )
    op.create_index(
        "ix_response_approvals_response_action_id",
        "response_approvals",
        ["response_action_id"],
    )

    # Each organization gets one policy per supported action.
    op.create_table(
        "response_policies",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "tenant_id",
            sa.Integer(),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column("action_name", sa.String(100), nullable=False),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "auto_execute",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "minimum_severity",
            sa.Integer(),
            nullable=False,
            server_default="4",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "action_name",
            name="uq_response_policy_tenant_action",
        ),
    )

    op.create_index(
        "ix_response_policies_id",
        "response_policies",
        ["id"],
    )
    op.create_index(
        "ix_response_policies_tenant_id",
        "response_policies",
        ["tenant_id"],
    )


def downgrade() -> None:
    # Remove dependent tables before the table they reference.
    op.drop_index(
        "ix_response_policies_tenant_id",
        table_name="response_policies",
    )
    op.drop_index(
        "ix_response_policies_id",
        table_name="response_policies",
    )
    op.drop_table("response_policies")

    op.drop_index(
        "ix_response_approvals_response_action_id",
        table_name="response_approvals",
    )
    op.drop_index(
        "ix_response_approvals_tenant_id",
        table_name="response_approvals",
    )
    op.drop_index(
        "ix_response_approvals_id",
        table_name="response_approvals",
    )
    op.drop_table("response_approvals")

    op.drop_index(
        "ix_response_actions_status",
        table_name="response_actions",
    )
    op.drop_index(
        "ix_response_actions_source",
        table_name="response_actions",
    )
    op.drop_index(
        "ix_response_actions_action_name",
        table_name="response_actions",
    )
    op.drop_index(
        "ix_response_actions_incident_id",
        table_name="response_actions",
    )
    op.drop_index(
        "ix_response_actions_alert_id",
        table_name="response_actions",
    )
    op.drop_index(
        "ix_response_actions_tenant_id",
        table_name="response_actions",
    )
    op.drop_index(
        "ix_response_actions_id",
        table_name="response_actions",
    )
    op.drop_table("response_actions")
