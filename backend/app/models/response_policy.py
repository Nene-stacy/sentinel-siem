
from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean,
    ForeignKey,
    DateTime,
    UniqueConstraint,
    JSON,
)
from sqlalchemy.sql import func

from app.core.database import Base

class ResponsePolicy(Base):
    """
    Defines which response actions an organization allows SEER
    to initiate automatically.

    A policy is specific to one organization and one action.
    """

    __tablename__ = "response_policies"

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "rule_name",
            "action_name",
            name="uq_response_policy_tenant_action",
        ),
    )

    id = Column(Integer, primary_key=True, index=True)

    tenant_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    action_name = Column(String(100), nullable=False)

    # Whether SEER is allowed to consider this action automatically.
    enabled = Column(Boolean, nullable=False, default=False)

    # Whether an eligible automated request can execute without
    # waiting for a human approval.
    auto_execute = Column(Boolean, nullable=False, default=False)

    # Only alerts at or above this severity qualify.
    minimum_severity = Column(Integer, nullable=False, default=4)

    # Keep automation disabled until an organization explicitly
    # configures and enables its policy.
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
    rule_name = Column(
        String(255),
        nullable=False,
        default="*",
        server_default="*",
    )

    # Default action parameters applied to every request this
    # policy creates, for example {"agent_ids": ["001"]} or
    # {"integration_config_id": 2} for block_ip.
    parameters = Column(
        JSON,
        nullable=False,
        default=dict,
    )
