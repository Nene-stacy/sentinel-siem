
from datetime import datetime
from typing import Any

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    JSON,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class Event(Base):
    __tablename__ = "events"

    # Replay protection: the same delivered record is stored once
    # per organization. NULL fingerprints (legacy rows) are allowed.
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "ingest_fingerprint",
            name="uq_events_tenant_ingest_fingerprint",
        ),
    )

    id: Mapped[int] = mapped_column(
        primary_key=True,
        autoincrement=True,
    )

    # Every event belongs to exactly one organization.
    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    # Core event information
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    event_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
    )

    severity: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    message: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    action: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    outcome: Mapped[str | None] = mapped_column(
        String(50),
        nullable=True,
    )

    # Network information
    source_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True,
    )

    destination_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True,
    )

    source_port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    destination_port: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    network_protocol: Mapped[str | None] = mapped_column(
        String(30),
        nullable=True,
    )

    # Endpoint and agent information
    hostname: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        index=True,
    )

    agent_id: Mapped[str | None] = mapped_column(
        String(50),
        nullable=True,
        index=True,
    )

    agent_name: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    agent_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True,
    )

    username: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    # Process information
    process_name: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    process_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    process_command_line: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    # Authentication and Windows security information
    windows_event_id: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
        index=True,
    )

    logon_type: Mapped[str | None] = mapped_column(
        String(32),
        nullable=True,
    )

    authentication_package: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    failure_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    event_status: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    # Detection and threat intelligence information
    rule_id: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
        index=True,
    )

    rule_name: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    mitre_tactics: Mapped[list[str] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    mitre_techniques: Mapped[list[str] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    # Preserve original information for investigations
    raw_data: Mapped[dict[str, Any] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    event_metadata: Mapped[dict[str, Any] | None] = mapped_column(
        JSON,
        nullable=True,
    )

    # SHA-256 of the delivered record, set by the ingestion pipeline.
    ingest_fingerprint: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    # The registered device or tool that delivered this event, if any.
    data_source_id: Mapped[int | None] = mapped_column(
        ForeignKey("data_sources.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
