"""A signed instruction SEER sends to an installed agent."""

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class AgentCommand(Base):
    """
    One typed, signed, expiring command for one device.

    The agent's root helper verifies the signature itself, so a stolen
    device key or a compromised agent process cannot invent commands.
    """

    __tablename__ = "agent_commands"

    # A random identifier; the helper refuses to run the same one twice.
    id: Mapped[str] = mapped_column(String(40), primary_key=True)

    tenant_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    data_source_id: Mapped[int] = mapped_column(
        ForeignKey("data_sources.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # The response request this carries out (none for undo commands).
    response_action_id: Mapped[int | None] = mapped_column(
        ForeignKey("response_actions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    # block_ip, unblock_ip, lock_account, unlock_account, end_session
    action: Mapped[str] = mapped_column(String(40), nullable=False)

    # The exact signed payload and its signature.
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    signature: Mapped[str] = mapped_column(String(200), nullable=False)

    # Practice mode: the helper reports what it would do and does nothing.
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # PENDING, DELIVERED, SUCCEEDED, FAILED, REFUSED, EXPIRED
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="PENDING", index=True
    )

    # The command this one reverses, when it is an undo.
    undo_of: Mapped[str | None] = mapped_column(String(40), nullable=True)
    undone_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
