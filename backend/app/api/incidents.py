
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.permissions import require_roles
from app.core.tenant import get_db
from app.models.audit_log import AuditLog
from app.models.response_action import ResponseAction
from app.models.user import User
from app.schemas.incidents import (
    IncidentAssignment,
    IncidentCreate,
    IncidentStatusUpdate,
    IncidentUpdate,
)
from app.services.incident_service import (
    add_alert_to_incident,
    assign_incident,
    change_incident_status,
    create_incident,
    get_incident,
    list_incidents,
    remove_alert_from_incident,
    update_incident,
)

router = APIRouter(
    prefix="/api/v1/incidents",
    tags=["Incident Management"],
)

AUTHORIZED_ROLES = ("ORG_ADMIN", "ANALYST")
# Viewers can read incidents but not change them.
READ_ROLES = ("ORG_ADMIN", "ANALYST", "VIEWER")

@router.post("")
def create_new_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*AUTHORIZED_ROLES)),
):
    """Create an incident, optionally attaching existing alerts."""
    return create_incident(
        db=db,
        current_user=current_user,
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        priority=payload.priority,
        alert_ids=payload.alert_ids,
        assigned_to=payload.assigned_to,
    )

@router.get("")
def get_incidents(
    incident_status: Literal[
        "OPEN",
        "INVESTIGATING",
        "MONITORING",
        "CONTAINED",
        "RESOLVED",
        "CLOSED",
    ] | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*READ_ROLES)),
):
    """List incidents belonging to the authenticated organization."""
    return list_incidents(
        db=db,
        organization_id=current_user.organization_id,
        limit=limit,
        offset=offset,
        incident_status=incident_status,
    )

@router.get("/{incident_id}")
def get_incident_details(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*READ_ROLES)),
):
    return get_incident(
        db=db,
        incident_id=incident_id,
        organization_id=current_user.organization_id,
    )

@router.patch("/{incident_id}")
def edit_incident(
    incident_id: int,
    payload: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*AUTHORIZED_ROLES)),
):
    return update_incident(
        db=db,
        incident_id=incident_id,
        organization_id=current_user.organization_id,
        current_user=current_user,
        changes=payload.dict(exclude_unset=True),
    )

@router.post("/{incident_id}/assign")
def assign_incident_to_user(
    incident_id: int,
    payload: IncidentAssignment,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*AUTHORIZED_ROLES)),
):
    return assign_incident(
        db=db,
        incident_id=incident_id,
        organization_id=current_user.organization_id,
        current_user=current_user,
        assigned_to=payload.assigned_to,
    )

@router.post("/{incident_id}/alerts/{alert_id}")
def attach_alert(
    incident_id: int,
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*AUTHORIZED_ROLES)),
):
    return add_alert_to_incident(
        db=db,
        incident_id=incident_id,
        alert_id=alert_id,
        organization_id=current_user.organization_id,
        current_user=current_user,
    )

@router.delete("/{incident_id}/alerts/{alert_id}")
def detach_alert(
    incident_id: int,
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*AUTHORIZED_ROLES)),
):
    return remove_alert_from_incident(
        db=db,
        incident_id=incident_id,
        alert_id=alert_id,
        organization_id=current_user.organization_id,
        current_user=current_user,
    )

@router.post("/{incident_id}/status")
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*AUTHORIZED_ROLES)),
):
    return change_incident_status(
        db=db,
        incident_id=incident_id,
        organization_id=current_user.organization_id,
        current_user=current_user,
        new_status=payload.status,
        resolution=payload.resolution,
        resolution_notes=payload.resolution_notes,
    )


@router.get("/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*READ_ROLES)),
):
    """
    Everything that happened on an incident, oldest first: analyst
    actions from the audit log and automated or requested responses.
    """

    incident = get_incident(
        db=db,
        incident_id=incident_id,
        organization_id=current_user.organization_id,
    )
    tenant_id = current_user.organization_id

    emails = dict(
        db.query(User.id, User.email)
        .filter(User.organization_id == tenant_id)
        .all()
    )

    entries = []

    audits = (
        db.query(AuditLog)
        .filter(
            AuditLog.tenant_id == tenant_id,
            AuditLog.target_type == "incident",
            AuditLog.target_id == str(incident["id"]),
        )
        .order_by(AuditLog.created_at.asc())
        .limit(500)
        .all()
    )

    for audit in audits:
        entries.append({
            "at": audit.created_at,
            "kind": "activity",
            "action": audit.action,
            "actor": emails.get(audit.actor_user_id, "SEER (automated)"),
            "details": audit.details or {},
        })

    alert_ids = incident["alert_ids"]
    response_filter = ResponseAction.incident_id == incident["id"]

    if alert_ids:
        response_filter = response_filter | ResponseAction.alert_id.in_(alert_ids)

    responses = (
        db.query(ResponseAction)
        .filter(ResponseAction.tenant_id == tenant_id, response_filter)
        .order_by(ResponseAction.requested_at.asc())
        .limit(500)
        .all()
    )

    for response in responses:
        entries.append({
            "at": response.requested_at,
            "kind": "response",
            "action": response.action_name,
            "actor": (
                emails.get(response.requested_by, "Unknown user")
                if response.requested_by
                else "SEER (automated)"
            ),
            "details": {
                "response_id": response.id,
                "status": response.status,
                "alert_id": response.alert_id,
                "target": {
                    key: (response.parameters or {}).get(key)
                    for key in ("ip", "agent_ids")
                    if (response.parameters or {}).get(key)
                },
                "error": response.error_message,
            },
        })

    entries.sort(key=lambda entry: entry["at"].timestamp() if entry["at"] else 0)

    return entries
