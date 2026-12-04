
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class Incident(Base):
    """A security incident that can group multiple related alerts."""

    __tablename__ = "incidents"

    __table_args__ = (
        CheckConstraint(
            "severity >= 0 AND severity <= 10",
            name="ck_incidents_severity_range",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
        autoincrement=True,
    )

    # Every incident belongs to exactly one SEER organization.
    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="",
    )

    # Use the same numeric severity scale as SEER alerts.
    severity: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
    )

    # Priority represents how urgently the organization should respond.
    priority: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="MEDIUM",
    )

    # OPEN, INVESTIGATING, CONTAINED, RESOLVED or CLOSED.
    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
        default="OPEN",
        index=True,
    )

    # The analyst currently responsible for the incident.
    assigned_to: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
        index=True,
    )

    # Keep track of who originally created the incident.
    # NULL means SEER created it through an automated response.
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
        # Why the incident was ultimately closed.
    resolution: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True,
    )

    # Analyst's explanation of the final decision.
    resolution_notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
