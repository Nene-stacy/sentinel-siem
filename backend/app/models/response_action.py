
from sqlalchemy import (
    Column,
    Integer,
    String,
    ForeignKey,
    DateTime,
    JSON,
    Text,
)
from sqlalchemy.sql import func

from app.core.database import Base

class ResponseAction(Base):
    """
    Records a response requested for an alert or incident.

    A response can be initiated automatically by SEER or manually
    by an analyst. Both paths use the same execution workflow.
    """

    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True)

    # Every response belongs to one organization.
    tenant_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    # The alert that triggered or received this response.
    alert_id = Column(
        Integer,
        ForeignKey("alerts.id"),
        nullable=False,
        index=True,
    )

    # An alert may already belong to an incident.
    incident_id = Column(
        Integer,
        ForeignKey("incidents.id"),
        nullable=True,
        index=True,
    )

    # Examples: block_ip, isolate_host, notify, collect_forensics.
    action_name = Column(String(100), nullable=False, index=True)

    # AUTOMATED or HUMAN.
    source = Column(String(20), nullable=False, index=True)

    # PENDING_APPROVAL, APPROVED, REJECTED, EXECUTING,
    # SUCCEEDED, FAILED, or CANCELLED.
    status = Column(
        String(30),
        nullable=False,
        default="PENDING_APPROVAL",
        index=True,
    )

    # Action-specific information, such as an IP address or hostname.
    parameters = Column(JSON, nullable=False, default=dict)

    # Human requests have a user. Automated requests may not.
    requested_by = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True,
    )

    # The user who approved the response, when approval was required.
    approved_by = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True,
    )

    # Store the result returned by the registered SOAR action handler.
    execution_result = Column(JSON, nullable=True)

    # A readable explanation when execution fails.
    error_message = Column(Text, nullable=True)

    requested_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    approved_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)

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