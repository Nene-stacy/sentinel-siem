from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.core.database import Base


class AccountToken(Base):
    """
    A one-time link for joining SEER or choosing a new password.

    Only a hash of the token is stored. The token itself exists in the
    email and nowhere else, so a copy of this table does not let anyone
    take over an account.
    """

    __tablename__ = "account_tokens"

    __table_args__ = (
        # Looking a token up by its hash is the hot path on every use.
        Index("ix_account_tokens_hash", "token_hash", unique=True),
        # Counting a user's recent requests, to throttle them.
        Index("ix_account_tokens_user_created", "user_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )

    # INVITE: a new person setting their first password.
    # RESET: someone who has forgotten theirs.
    purpose: Mapped[str] = mapped_column(String(10), nullable=False)

    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    # Set the moment the token is accepted, so a link in an old email or a
    # forwarded message cannot be used a second time.
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
