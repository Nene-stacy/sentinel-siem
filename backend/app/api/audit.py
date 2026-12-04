"""
Who did what, and when.

SEER has recorded this since the beginning but never showed it to anyone,
which makes it useless for the two things an audit trail is for: answering
"who turned that off" during an incident, and proving to an auditor that
changes are tracked. Reading it is restricted to administrators, because
it names people.
"""

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.permissions import ORG_ADMIN, require_roles
from app.core.tenant import get_db
from app.models.audit_log import AuditLog
from app.models.user import User


router = APIRouter(prefix="/api/v1/audit", tags=["Audit"])


@router.get("")
def list_audit_entries(
    days: int = Query(default=30, ge=1, le=366),
    action: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """Recent administrative activity in this organization."""

    since = datetime.now(timezone.utc) - timedelta(days=days)

    query = db.query(AuditLog).filter(
        AuditLog.tenant_id == current_user.organization_id,
        AuditLog.created_at >= since,
    )

    if action:
        query = query.filter(AuditLog.action == action)

    entries = (
        query.order_by(AuditLog.created_at.desc()).limit(limit).all()
    )

    # One lookup for the names rather than one per row.
    actor_ids = {entry.actor_user_id for entry in entries if entry.actor_user_id}
    names = {
        row[0]: row[1]
        for row in db.query(User.id, User.email)
        .filter(User.organization_id == current_user.organization_id)
        .filter(User.id.in_(actor_ids or {0}))
        .all()
    }

    return [
        {
            "id": entry.id,
            "action": entry.action,
            "target_type": entry.target_type,
            "target_id": entry.target_id,
            # SEER's own scheduled work has no person behind it, and
            # saying so is better than leaving the column empty.
            "actor": names.get(entry.actor_user_id or 0, "SEER (automatic)"),
            "details": entry.details,
            "created_at": entry.created_at,
        }
        for entry in entries
    ]


@router.get("/actions")
def list_actions(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """The kinds of activity recorded, so the view can offer a filter."""

    rows = (
        db.query(AuditLog.action)
        .filter(AuditLog.tenant_id == current_user.organization_id)
        .distinct()
        .all()
    )

    return sorted(row[0] for row in rows)
