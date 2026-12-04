"""A device or tool an organization has connected to SEER."""

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    JSON,
    String,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class DataSource(Base):
    """
    One monitored device or tool, e.g. "web-01 (Linux server)" or
    "HQ FortiGate". Each has its own ingestion key, so SEER can show
    per-device health and a single device can be revoked.
    """

    __tablename__ = "data_sources"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)

    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)

    # Catalogue entry, e.g. "linux_server", "fortigate", "microsoft_365".
    product: Mapped[str] = mapped_column(String(50), nullable=False)

    # The ingestion adapter this device sends to, e.g. "linux_syslog".
    source_type: Mapped[str] = mapped_column(String(50), nullable=False)

    # Optional details the organization recorded about the device.
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    location: Mapped[str | None] = mapped_column(String(255), nullable=True)

    credential_id: Mapped[int] = mapped_column(
        ForeignKey("integration_credentials.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )

    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    # Health, updated on every successful delivery.
    events_received: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )

    last_event_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # A short description of the latest event, to confirm the right
    # logs are arriving ("authentication_failure · web-01 · 203.0.113.5").
    last_event_summary: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True,
    )

    # Set when the device runs SEER's connection test with its key,
    # proving it can reach SEER and authenticate.
    last_test_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_test_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True,
    )

    # The address the device's logs most recently arrived from.
    last_seen_ip: Mapped[str | None] = mapped_column(
        String(45),
        nullable=True,
    )

    # SEER agent only: the last heartbeat the installed agent sent,
    # what it reported about its host, and its software inventory.
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    agent_info: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    inventory: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    inventory_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # SEER agent only: may SEER act on this device? "off" (default),
    # "practice" (the agent reports what it would do, and does nothing)
    # or "live". An administrator chooses, per device.
    response_mode: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
        default="off",
        server_default="off",
    )
