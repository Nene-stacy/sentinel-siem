"""enable automated containment and shared ingestion

Allows SEER (not a user) to create incidents and attach alerts,
adds default parameters to response policies, and adds TLS
verification control to integration configs.

Revision ID: b7e21c4d9a10
Revises: 3db0e8c9b9f1
Create Date: 2026-11-28 16:00:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "b7e21c4d9a10"
down_revision: Union[str, Sequence[str], None] = "3db0e8c9b9f1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # The rule_name migration kept the old (tenant, action) unique
    # constraint, which allowed only one policy per action. Policies
    # are unique per tenant, rule and action.
    op.drop_constraint(
        "uq_response_policy_tenant_action",
        "response_policies",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_response_policy_tenant_action",
        "response_policies",
        ["tenant_id", "rule_name", "action_name"],
    )

    # Every event must belong to an organization. Enforce it when no
    # legacy rows are missing a tenant; otherwise those rows must be
    # assigned or removed first, and the migration says so.
    connection = op.get_bind()
    orphaned = connection.execute(
        sa.text("SELECT COUNT(*) FROM events WHERE tenant_id IS NULL")
    ).scalar()

    if orphaned:
        raise RuntimeError(
            f"{orphaned} event(s) have no tenant_id. Assign them to an "
            "organization or delete them, then rerun the migration."
        )

    op.alter_column(
        "events",
        "tenant_id",
        existing_type=sa.Integer(),
        nullable=False,
    )

    # Every event query filters by organization.
    op.create_index("ix_events_tenant_id", "events", ["tenant_id"])

    # Automated incidents have no human creator.
    op.alter_column(
        "incidents",
        "created_by",
        existing_type=sa.Integer(),
        nullable=True,
    )

    op.alter_column(
        "incident_alerts",
        "added_by_user_id",
        existing_type=sa.Integer(),
        nullable=True,
    )

    op.add_column(
        "response_policies",
        sa.Column(
            "parameters",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
    )

    op.add_column(
        "integration_configs",
        sa.Column(
            "verify_tls",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
    )


    # Replay protection for the shared ingestion pipeline.
    op.add_column(
        "events",
        sa.Column("ingest_fingerprint", sa.String(length=64), nullable=True),
    )
    op.create_unique_constraint(
        "uq_events_tenant_ingest_fingerprint",
        "events",
        ["tenant_id", "ingest_fingerprint"],
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_events_tenant_ingest_fingerprint",
        "events",
        type_="unique",
    )
    op.drop_column("events", "ingest_fingerprint")
    op.drop_index("ix_events_tenant_id", table_name="events")

    op.alter_column(
        "events",
        "tenant_id",
        existing_type=sa.Integer(),
        nullable=True,
    )

    op.drop_constraint(
        "uq_response_policy_tenant_action",
        "response_policies",
        type_="unique",
    )
    op.create_unique_constraint(
        "uq_response_policy_tenant_action",
        "response_policies",
        ["tenant_id", "action_name"],
    )
    op.drop_column("integration_configs", "verify_tls")
    op.drop_column("response_policies", "parameters")

    # Downgrading fails if SEER has already created system-owned
    # incidents. Reassign or delete them before downgrading.
    op.alter_column(
        "incident_alerts",
        "added_by_user_id",
        existing_type=sa.Integer(),
        nullable=False,
    )

    op.alter_column(
        "incidents",
        "created_by",
        existing_type=sa.Integer(),
        nullable=False,
    )
