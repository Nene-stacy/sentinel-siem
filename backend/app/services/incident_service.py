
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.incident import Incident
from app.models.incident_alert import IncidentAlert
from app.models.user import User
from app.services.audit import record_audit
from app.services.soar.actors import SystemActor

ALLOWED_TRANSITIONS = {
    "OPEN": {
        "INVESTIGATING",
        "MONITORING",
        "CLOSED",
    },
    "INVESTIGATING": {
        "CONTAINED",
        "MONITORING",
        "RESOLVED",
    },
    "MONITORING": {
        "INVESTIGATING",
        "RESOLVED",
        "CLOSED",
    },
    "CONTAINED": {
        "INVESTIGATING",
        "MONITORING",
        "RESOLVED",
    },
    "RESOLVED": {
        "CLOSED",
        "INVESTIGATING",
        "MONITORING",
    },
    "CLOSED": {
        "INVESTIGATING",
    },
}

def _get_incident(
    db: Session,
    incident_id: int,
    organization_id: int,
) -> Incident:
    """Retrieve an incident without crossing organization boundaries."""
    incident = (
        db.query(Incident)
        .filter(
            Incident.id == incident_id,
            Incident.tenant_id == organization_id,
        )
        .first()
    )

    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    return incident

def _get_active_analyst(
    db: Session,
    user_id: int,
    organization_id: int,
) -> User:
    """Only active users from the same organization can be assigned."""
    user = (
        db.query(User)
        .filter(
            User.id == user_id,
            User.organization_id == organization_id,
            User.is_active.is_(True),
        )
        .first()
    )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active user not found in this organization.",
        )

    if user.role not in {"ORG_ADMIN", "ANALYST"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The selected user cannot be assigned incidents.",
        )

    return user

def _validate_alerts(
    db: Session,
    alert_ids: list[int],
    organization_id: int,
) -> list[Alert]:
    """Check every alert before attaching any of them to an incident."""
    unique_ids = list(dict.fromkeys(alert_ids))

    if not unique_ids:
        return []

    alerts = (
        db.query(Alert)
        .filter(
            Alert.id.in_(unique_ids),
            Alert.tenant_id == organization_id,
        )
        .all()
    )

    if len(alerts) != len(unique_ids):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                "One or more alerts were not found in your organization."
            ),
        )

    return alerts

def _serialize_incident(
    db: Session,
    incident: Incident,
) -> dict:
    """Build a predictable API response, including associated alert IDs."""
    associations = (
        db.query(IncidentAlert)
        .filter(
            IncidentAlert.incident_id == incident.id,
            IncidentAlert.tenant_id == incident.tenant_id,
        )
        .order_by(IncidentAlert.added_at.asc())
        .all()
    )

    return {
        "id": incident.id,
        "tenant_id": incident.tenant_id,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity,
        "priority": incident.priority,
        "status": incident.status,
        "assigned_to": incident.assigned_to,
        "created_by": incident.created_by,
        "alert_ids": [item.alert_id for item in associations],
        "alert_count": len(associations),
        "created_at": incident.created_at,
        "updated_at": incident.updated_at,
        "resolved_at": incident.resolved_at,
        "closed_at": incident.closed_at,
        "resolution": incident.resolution,
        "resolution_notes": incident.resolution_notes,
    }

def create_incident(
    db: Session,
    current_user: User | SystemActor,
    title: str,
    description: str,
    severity: int,
    priority: str,
    alert_ids: list[int],
    assigned_to: int | None = None,
) -> dict:
    """Create an incident and optionally attach existing alerts."""
    try:
        # Validate references before creating any records.
        alerts = _validate_alerts(
            db,
            alert_ids,
            current_user.organization_id,
        )

        if assigned_to is not None:
            _get_active_analyst(
                db,
                assigned_to,
                current_user.organization_id,
            )

        incident = Incident(
            tenant_id=current_user.organization_id,
            title=title,
            description=description,
            severity=severity,
            priority=priority,
            status="OPEN",
            assigned_to=assigned_to,
            created_by=current_user.id,
        )

        db.add(incident)
        db.flush()

        for alert in alerts:
            db.add(
                IncidentAlert(
                    tenant_id=current_user.organization_id,
                    incident_id=incident.id,
                    alert_id=alert.id,
                    added_by_user_id=current_user.id,
                )
            )

        record_audit(
            db=db,
            tenant_id=current_user.organization_id,
            actor_user_id=current_user.id,
            action="INCIDENT_CREATED",
            target_type="incident",
            target_id=incident.id,
            details={
                "title": title,
                "severity": severity,
                "priority": priority,
                "alert_ids": [alert.id for alert in alerts],
                "assigned_to": assigned_to,
                "created_by_type": (
                    "SYSTEM" if current_user.id is None else "USER"
                ),
            },
        )

        db.commit()
        db.refresh(incident)

        return _serialize_incident(db, incident)

    except Exception:
        db.rollback()
        raise

def list_incidents(
    db: Session,
    organization_id: int,
    limit: int = 50,
    offset: int = 0,
    incident_status: str | None = None,
) -> list[dict]:
    """List incidents belonging only to the requesting organization."""
    query = db.query(Incident).filter(
        Incident.tenant_id == organization_id
    )

    if incident_status:
        query = query.filter(Incident.status == incident_status)

    incidents = (
        query.order_by(Incident.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return [
        _serialize_incident(db, incident)
        for incident in incidents
    ]

def get_incident(
    db: Session,
    incident_id: int,
    organization_id: int,
) -> dict:
    incident = _get_incident(db, incident_id, organization_id)
    return _serialize_incident(db, incident)

def update_incident(
    db: Session,
    incident_id: int,
    organization_id: int,
    current_user: User,
    changes: dict,
) -> dict:
    """Update editable incident details without changing its status."""
    incident = _get_incident(db, incident_id, organization_id)

    if incident.status == "CLOSED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Closed incidents must be reopened before editing.",
        )

    changes = {
        key: value
        for key, value in changes.items()
        if value is not None
    }

    if not changes:
        return _serialize_incident(db, incident)

    try:
        old_values = {
            key: getattr(incident, key)
            for key in changes
        }

        for key, value in changes.items():
            setattr(incident, key, value)

        record_audit(
            db=db,
            tenant_id=organization_id,
            actor_user_id=current_user.id,
            action="INCIDENT_UPDATED",
            target_type="incident",
            target_id=incident.id,
            details={
                "before": old_values,
                "after": changes,
            },
        )

        db.commit()
        db.refresh(incident)

        return _serialize_incident(db, incident)

    except Exception:
        db.rollback()
        raise

def assign_incident(
    db: Session,
    incident_id: int,
    organization_id: int,
    current_user: User,
    assigned_to: int | None,
) -> dict:
    """Assign or unassign an incident."""
    incident = _get_incident(db, incident_id, organization_id)

    if incident.status == "CLOSED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Reopen the incident before changing its assignment.",
        )

    if assigned_to is not None:
        _get_active_analyst(
            db,
            assigned_to,
            organization_id,
        )

    old_assignee = incident.assigned_to

    try:
        incident.assigned_to = assigned_to

        record_audit(
            db=db,
            tenant_id=organization_id,
            actor_user_id=current_user.id,
            action="INCIDENT_ASSIGNED",
            target_type="incident",
            target_id=incident.id,
            details={
                "previous_assignee": old_assignee,
                "new_assignee": assigned_to,
            },
        )

        db.commit()
        db.refresh(incident)

        return _serialize_incident(db, incident)

    except Exception:
        db.rollback()
        raise

def add_alert_to_incident(
    db: Session,
    incident_id: int,
    alert_id: int,
    organization_id: int,
    current_user: User,
) -> dict:
    incident = _get_incident(db, incident_id, organization_id)

    if incident.status == "CLOSED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Reopen the incident before adding alerts.",
        )

    alerts = _validate_alerts(db, [alert_id], organization_id)
    alert = alerts[0]

    existing = (
        db.query(IncidentAlert)
        .filter(
            IncidentAlert.incident_id == incident.id,
            IncidentAlert.alert_id == alert.id,
            IncidentAlert.tenant_id == organization_id,
        )
        .first()
    )

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This alert is already attached to the incident.",
        )

    try:
        db.add(
            IncidentAlert(
                tenant_id=organization_id,
                incident_id=incident.id,
                alert_id=alert.id,
                added_by_user_id=current_user.id,
            )
        )

        record_audit(
            db=db,
            tenant_id=organization_id,
            actor_user_id=current_user.id,
            action="INCIDENT_ALERT_ADDED",
            target_type="incident",
            target_id=incident.id,
            details={"alert_id": alert.id},
        )

        db.commit()
        db.refresh(incident)

        return _serialize_incident(db, incident)

    except Exception:
        db.rollback()
        raise

def remove_alert_from_incident(
    db: Session,
    incident_id: int,
    alert_id: int,
    organization_id: int,
    current_user: User,
) -> dict:
    incident = _get_incident(db, incident_id, organization_id)

    association = (
        db.query(IncidentAlert)
        .filter(
            IncidentAlert.incident_id == incident.id,
            IncidentAlert.alert_id == alert_id,
            IncidentAlert.tenant_id == organization_id,
        )
        .first()
    )

    if association is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="This alert is not attached to the incident.",
        )

    try:
        db.delete(association)

        record_audit(
            db=db,
            tenant_id=organization_id,
            actor_user_id=current_user.id,
            action="INCIDENT_ALERT_REMOVED",
            target_type="incident",
            target_id=incident.id,
            details={"alert_id": alert_id},
        )

        db.commit()
        db.refresh(incident)

        return _serialize_incident(db, incident)

    except Exception:
        db.rollback()
        raise

def change_incident_status(
    db: Session,
    incident_id: int,
    organization_id: int,
    current_user: User,
    new_status: str,
    resolution: str | None = None,
    resolution_notes: str | None = None,
) -> dict:
    """Change an incident's status while preserving its lifecycle history."""

    incident = _get_incident(db, incident_id, organization_id)

    allowed = ALLOWED_TRANSITIONS.get(incident.status, set())

    if new_status not in allowed:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Cannot change incident status from "
                f"{incident.status} to {new_status}."
            ),
        )

    # Closing an incident always requires a reason and an explanation.
    if new_status == "CLOSED":
        if not resolution:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="A resolution classification is required to close an incident.",
            )

        if not resolution_notes or not resolution_notes.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Resolution notes are required before closing an incident.",
            )

        # A genuine positive incident should go through investigation
        # and resolution before it can be closed.
        if (
            incident.status == "OPEN"
            and resolution == "TRUE_POSITIVE"
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "A true-positive incident must be investigated "
                    "and resolved before closure."
                ),
            )

    elif resolution is not None or resolution_notes is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Resolution details can only be supplied when closing an incident.",
        )

    old_status = incident.status
    now = datetime.now(timezone.utc)

    try:
        incident.status = new_status

        if new_status == "RESOLVED":
            incident.resolved_at = now
            incident.closed_at = None

        elif new_status == "CLOSED":
            incident.closed_at = now
            incident.resolution = resolution
            incident.resolution_notes = resolution_notes.strip()

        elif new_status == "INVESTIGATING":
            # Reopening an incident clears its current closure details.
            # The audit log retains the previous decision.
            incident.resolved_at = None
            incident.closed_at = None
            incident.resolution = None
            incident.resolution_notes = None

        elif new_status == "MONITORING":
            incident.resolved_at = None
            incident.closed_at = None

        record_audit(
            db=db,
            tenant_id=organization_id,
            actor_user_id=current_user.id,
            action="INCIDENT_STATUS_CHANGED",
            target_type="incident",
            target_id=incident.id,
            details={
                "previous_status": old_status,
                "new_status": new_status,
                "resolution": resolution,
                "resolution_notes": resolution_notes,
            },
        )

        db.commit()
        db.refresh(incident)

        return _serialize_incident(db, incident)

    except Exception:
        db.rollback()
        raise
