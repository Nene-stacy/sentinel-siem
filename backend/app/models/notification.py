from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.core.database import Base


class NotificationRecipient(Base):
    """
    Someone SEER tells when it finds something.

    Deliberately not tied to a user account. An organization with no
    security team often wants its IT contractor or a manager reached, and
    those people may never sign in to SEER.
    """

    __tablename__ = "notification_recipients"

    __table_args__ = (
        # A recipient with neither address is unreachable, so the database
        # refuses one rather than failing quietly at send time.
        CheckConstraint(
            "email IS NOT NULL OR phone IS NOT NULL",
            name="ck_recipient_has_an_address",
        ),
        Index("ix_notification_recipients_tenant_id", "tenant_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    tenant_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
    )

    # Who this is, in words, so a list of recipients is readable.
    name: Mapped[str] = mapped_column(String(120), nullable=False)

    email: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # International format, for example +2348012345678. Gateways reject
    # local formats once a message leaves the country of the sender.
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # 3 is Medium. Raising it to 4 means only High and Critical.
    minimum_severity: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=3,
        server_default="3",
    )

    # A new finding at or above the threshold.
    on_alert: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default="true",
    )

    # SEER wants to contain something and needs a person to say yes.
    # Separate from on_alert because this one is time-critical: until
    # somebody answers, the containment does not happen.
    on_approval: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default="true",
    )

    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default="true",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class NotificationDelivery(Base):
    """
    A record of each message SEER tried to send.

    It stops the same finding being sent twice, enforces the hourly cap,
    and answers the question that matters after an incident: was anybody
    actually told, and when?
    """

    __tablename__ = "notification_deliveries"

    __table_args__ = (
        # The duplicate check and the hourly cap both read this.
        Index(
            "ix_notification_deliveries_recipient_created",
            "recipient_id",
            "created_at",
        ),
        Index(
            "ix_notification_deliveries_subject",
            "recipient_id",
            "kind",
            "alert_id",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    tenant_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    recipient_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("notification_recipients.id", ondelete="CASCADE"),
        nullable=False,
    )

    # ALERT: a finding. APPROVAL: SEER is waiting for a decision.
    # TEST: someone checked that the address works.
    kind: Mapped[str] = mapped_column(String(20), nullable=False)

    channel: Mapped[str] = mapped_column(String(10), nullable=False)

    alert_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("alerts.id"),
        nullable=True,
    )

    response_action_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("response_actions.id"),
        nullable=True,
    )

    # SENT, FAILED or SUPPRESSED (over the hourly cap).
    status: Mapped[str] = mapped_column(String(12), nullable=False)

    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )
