
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.event import Event
from app.models.user import User
from app.services.audit import record_audit


# These limits prevent a single investigation from retrieving
# an unnecessarily large amount of event data.
DEFAULT_LOOKBACK_HOURS = 24
MAX_CORRELATED_EVENTS = 50
MAX_CORRELATED_ALERTS = 50


def correlate_alert(
    db: Session,
    alert: Alert,
    current_user: User,
    lookback_hours: int = DEFAULT_LOOKBACK_HOURS,
) -> dict:
    """
    Find other events and alerts connected to the original alert.

    Correlation currently uses three indicators:
    - Source IP address
    - Username
    - Hostname

    All database queries are restricted to the alert's organization.
    """

    if not 1 <= lookback_hours <= 168:
        raise ValueError(
            "The correlation time window must be between 1 and 168 hours."
        )

    # Confirm the user is authorized to investigate this alert.
    if current_user.organization_id != alert.tenant_id:
        raise ValueError("The alert does not belong to this organization.")

    # An alert without a linked event has no original event indicators
    # for this initial correlation implementation.
    if alert.event_id is None:
        return {
            "alert_id": alert.id,
            "lookback_hours": lookback_hours,
            "indicators": {},
            "related_event_count": 0,
            "related_alert_count": 0,
            "related_events": [],
            "related_alerts": [],
            "limitations": [
                "This alert has no linked event for correlation."
            ],
        }

    original_event = (
        db.query(Event)
        .filter(
            Event.id == alert.event_id,
            Event.tenant_id == alert.tenant_id,
        )
        .first()
    )

    if original_event is None:
        return {
            "alert_id": alert.id,
            "lookback_hours": lookback_hours,
            "indicators": {},
            "related_event_count": 0,
            "related_alert_count": 0,
            "related_events": [],
            "related_alerts": [],
            "limitations": [
                "The linked event could not be found in this organization."
            ],
        }

    # Extract the indicators that can be used to find related activity.
    indicators = {
        "source_ip": original_event.source_ip,
        "username": original_event.username,
        "hostname": original_event.hostname,
    }

    # Build the search conditions dynamically.
    # If an indicator is missing, we simply do not search using it.
    matching_conditions = []

    if indicators["source_ip"]:
        matching_conditions.append(
            Event.source_ip == indicators["source_ip"]
        )

    if indicators["username"]:
        matching_conditions.append(
            Event.username == indicators["username"]
        )

    if indicators["hostname"]:
        matching_conditions.append(
            Event.hostname == indicators["hostname"]
        )

    if not matching_conditions:
        return {
            "alert_id": alert.id,
            "lookback_hours": lookback_hours,
            "indicators": indicators,
            "related_event_count": 0,
            "related_alert_count": 0,
            "related_events": [],
            "related_alerts": [],
            "limitations": [
                "The original event does not contain an IP address, "
                "username or hostname that can be used for correlation."
            ],
        }

    # Search recent events only. The tenant filter is essential:
    # one organization must never see another organization's events.
    lookback_start = (
        datetime.now(timezone.utc)
        - timedelta(hours=lookback_hours)
    )

    related_events = (
        db.query(Event)
        .filter(
            Event.tenant_id == alert.tenant_id,
            Event.timestamp >= lookback_start,
            or_(*matching_conditions),
        )
        .order_by(Event.timestamp.desc())
        .limit(MAX_CORRELATED_EVENTS)
        .all()
    )

    # Find alerts generated from the events returned above.
    related_event_ids = [
        event.id for event in related_events
    ]

    related_alerts = []

    if related_event_ids:
        related_alerts = (
            db.query(Alert)
            .filter(
                Alert.tenant_id == alert.tenant_id,
                Alert.event_id.in_(related_event_ids),
                Alert.id != alert.id,
            )
            .order_by(Alert.detected_at.desc())
            .limit(MAX_CORRELATED_ALERTS)
            .all()
        )

    # Return a controlled selection of event fields rather than
    # exposing every field or the entire raw event payload.
    event_results = [
        {
            "event_id": event.id,
            "timestamp": (
                event.timestamp.isoformat()
                if event.timestamp else None
            ),
            "source": event.source,
            "event_type": event.event_type,
            "severity": event.severity,
            "source_ip": event.source_ip,
            "username": event.username,
            "hostname": event.hostname,
            "message": (
                event.message[:1000]
                if event.message else None
            ),
            "rule_name": event.rule_name,
        }
        for event in related_events
    ]

    alert_results = [
        {
            "alert_id": related_alert.id,
            "title": related_alert.title,
            "severity": related_alert.severity,
            "status": related_alert.status,
            "alert_type": related_alert.alert_type,
            "detected_at": (
                related_alert.detected_at.isoformat()
                if related_alert.detected_at else None
            ),
        }
        for related_alert in related_alerts
    ]

    limitations = []

    if len(related_events) == MAX_CORRELATED_EVENTS:
        limitations.append(
            "The event result limit was reached. Additional matching "
            "events may exist."
        )

    if len(related_alerts) == MAX_CORRELATED_ALERTS:
        limitations.append(
            "The alert result limit was reached. Additional matching "
            "alerts may exist."
        )

    # Record who performed the correlation and what it returned.
    record_audit(
        db=db,
        tenant_id=alert.tenant_id,
        actor_user_id=current_user.id,
        action="ALERT_CORRELATION_COMPLETED",
        target_type="alert",
        target_id=alert.id,
        details={
            "lookback_hours": lookback_hours,
            "related_event_count": len(event_results),
            "related_alert_count": len(alert_results),
        },
    )

    db.commit()

    return {
        "alert_id": alert.id,
        "lookback_hours": lookback_hours,
        "indicators": indicators,
        "related_event_count": len(event_results),
        "related_alert_count": len(alert_results),
        "related_events": event_results,
        "related_alerts": alert_results,
        "limitations": limitations,
    }
