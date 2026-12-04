
"""
Handlers for automated SOAR actions that can use existing SEER services.

Only register actions that have a real implementation.
"""

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.event import Event
from app.models.incident import Incident
from app.models.incident_alert import IncidentAlert
from app.services.incident_service import (
    add_alert_to_incident,
    assign_incident,
    create_incident as create_incident_record,
)

# Alerts about the same attacker or host within this window belong
# to the same automated incident.
INCIDENT_GROUPING_WINDOW = timedelta(hours=24)
ACTIVE_INCIDENT_STATUSES = ("OPEN", "INVESTIGATING", "CONTAINED", "MONITORING")


def _alert_entities(db: Session, alert: Alert) -> dict[str, str]:
    """The attacker IP, user and host an alert is about."""

    if alert.event_id is None:
        return {}

    event = (
        db.query(Event)
        .filter(Event.id == alert.event_id, Event.tenant_id == alert.tenant_id)
        .first()
    )

    if event is None:
        return {}

    return {
        key: value
        for key, value in (
            ("source_ip", event.source_ip),
            ("username", event.username),
            ("hostname", event.hostname),
        )
        if value
    }


def find_related_open_incident(db: Session, alert: Alert) -> Incident | None:
    """
    An active SEER-created incident sharing the alert's attacker IP,
    or (when the alert has no IP) its user or host.
    """

    entities = _alert_entities(db, alert)

    if not entities:
        return None

    # The attacker IP is the strongest link. Fall back to user/host
    # only when there is no IP, so one busy server does not swallow
    # unrelated attacks into a single incident.
    keys = ["source_ip"] if "source_ip" in entities else ["username", "hostname"]

    since = datetime.now(timezone.utc) - INCIDENT_GROUPING_WINDOW

    candidates = (
        db.query(Incident)
        .filter(
            Incident.tenant_id == alert.tenant_id,
            Incident.created_by.is_(None),
            Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
            Incident.created_at >= since,
        )
        .order_by(Incident.id.desc())
        .limit(50)
        .all()
    )

    for incident in candidates:
        linked_alerts = (
            db.query(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .filter(
                IncidentAlert.incident_id == incident.id,
                IncidentAlert.tenant_id == alert.tenant_id,
            )
            .limit(200)
            .all()
        )

        for linked in linked_alerts:
            if linked.id == alert.id:
                return incident

            other = _alert_entities(db, linked)

            if any(other.get(key) == entities.get(key) for key in keys if key in entities):
                return incident

    return None
from app.services.soar.action_registry import action_registry

def _incident_subject(db: Session, alert: Alert) -> str | None:
    entities = _alert_entities(db, alert)

    if "source_ip" in entities:
        return f"from {entities['source_ip']}"

    if "username" in entities:
        return f"user {entities['username']}"

    if "hostname" in entities:
        return f"on {entities['hostname']}"

    return None


def _create_incident_action(
    db,
    alert: Alert,
    current_user,
    parameters: dict[str, Any],
) -> dict:
    """
    Attach the alert to the open incident for the same attack, or
    create a new incident when there is none.
    """

    related = find_related_open_incident(db, alert)

    if related is not None:
        already_linked = (
            db.query(IncidentAlert.id)
            .filter(
                IncidentAlert.incident_id == related.id,
                IncidentAlert.alert_id == alert.id,
            )
            .first()
        )

        if already_linked is None:
            add_alert_to_incident(
                db=db,
                incident_id=related.id,
                alert_id=alert.id,
                organization_id=alert.tenant_id,
                current_user=current_user,
            )

        # Raise the incident's severity if this alert is worse.
        alert_incident_severity = max(0, min(10, int(alert.severity) * 2))

        if alert_incident_severity > related.severity:
            related.severity = alert_incident_severity
            db.commit()

        return {
            "incident_id": related.id,
            "incident_title": related.title,
            "alert_id": alert.id,
            "status": related.status,
            "grouped_into_existing": True,
            "created_by_type": (
                "SYSTEM" if current_user.id is None else "USER"
            ),
        }

    rule_name = getattr(alert, "rule_name", None) or "Security alert"
    alert_severity = int(alert.severity)

    # Incident severity uses a 0-10 scale.
    incident_severity = max(0, min(10, alert_severity * 2))

    if incident_severity >= 8:
        priority = "CRITICAL"
    elif incident_severity >= 6:
        priority = "HIGH"
    elif incident_severity >= 4:
        priority = "MEDIUM"
    else:
        priority = "LOW"

    incident = create_incident_record(
        db=db,
        current_user=current_user,
        title=(
            f"Automated incident: {rule_name}"
            + (f" ({subject})" if (subject := _incident_subject(db, alert)) else "")
        )[:255],
        description=(
            f"SEER automatically created this incident "
            f"from alert #{alert.id}, generated by rule "
            f"'{rule_name}'."
        ),
        severity=incident_severity,
        priority=priority,
        alert_ids=[alert.id],
        assigned_to=None,
    )

    return {
        "incident_id": incident["id"],
        "incident_title": incident["title"],
        "alert_id": alert.id,
        "status": incident["status"],
        "grouped_into_existing": False,
        "created_by_type": (
            "SYSTEM" if current_user.id is None else "USER"
        ),
    }

def _assign_incident_action(
    db,
    alert: Alert,
    current_user,
    parameters: dict[str, Any],
) -> dict:
    """Assign an existing incident to an active organization analyst."""

    incident_id = parameters.get("incident_id")
    assigned_to = parameters.get("assigned_to")

    if not incident_id or not assigned_to:
        raise HTTPException(
            status_code=422,
            detail="incident_id and assigned_to are required.",
        )

    return assign_incident(
        db=db,
        incident_id=int(incident_id),
        organization_id=alert.tenant_id,
        current_user=current_user,
        assigned_to=int(assigned_to),
    )

action_registry.register(
    "create_incident",
    _create_incident_action,
)

action_registry.register(
    "assign",
    _assign_incident_action,
)