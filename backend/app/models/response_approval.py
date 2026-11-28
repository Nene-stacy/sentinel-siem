
from sqlalchemy import (
    Column,
    Integer,
    String,
    ForeignKey,
    DateTime,
    Text,
)
from sqlalchemy.sql import func

from app.core.database import Base

class ResponseApproval(Base):
    """
    Keeps a history of approval decisions for response actions.

    This makes it possible to see who approved or rejected an action,
    when the decision happened, and why.
    """

    __tablename__ = "response_approvals"

    id = Column(Integer, primary_key=True, index=True)

    tenant_id = Column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    response_action_id = Column(
        Integer,
        ForeignKey("response_actions.id"),
        nullable=False,
        index=True,
    )

    reviewer_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False,
    )

    # APPROVED or REJECTED.
    decision = Column(String(20), nullable=False)

    comments = Column(Text, nullable=True)

    decided_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )