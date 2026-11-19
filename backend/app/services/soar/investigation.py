
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.user import User
from app.services.audit import record_audit
from app.services.soar.action_registry import action_registry
from app.services.soar.correlation import correlate_alert

def _correlate_action(
    db: Session,
    alert: Alert,
    current_user: User,
    parameters: dict,
) -> dict:
    """
    Run correlation as a registered SOAR action.

    We keep this as a separate handler so other SOAR components
    can reuse correlation without duplicating its logic.
    """

    lookback_hours = parameters.get("lookback_hours", 24)

    return correlate_alert(
        db=db,
        alert=alert,
        current_user=current_user,
        lookback_hours=lookback_hours,
    )

def _investigate_action(
    db: Session,
    alert: Alert,
    current_user: User,
    parameters: dict,
) -> dict:
    """
    Perform an initial investigation of an alert.

    At this stage, investigation focuses on finding related events
    and alerts. Later, we will extend it with enrichment and
    forensic evidence collection.
    """

    lookback_hours = parameters.get("lookback_hours", 24)

    # Start by checking whether other events or alerts are connected
    # to the activity that triggered this alert.
    correlation_result = action_registry.execute(
        action_name="correlate",
        db=db,
        alert=alert,
        current_user=current_user,
        parameters={
            "lookback_hours": lookback_hours,
        },
    )

    related_event_count = correlation_result.get(
        "related_event_count", 0
    )

    related_alert_count = correlation_result.get(
        "related_alert_count", 0
    )

    limitations = correlation_result.get("limitations", [])

    # Give the analyst useful next steps based on what we discovered.
    next_steps = []

    if related_event_count > 0:
        next_steps.append(
            "Review the related events and establish their timeline."
        )

    if related_alert_count > 0:
        next_steps.append(
            "Review the related alerts to determine whether they "
            "belong to the same incident."
        )

    if not related_event_count and not related_alert_count:
        next_steps.append(
            "No related activity was found within the selected "
            "correlation window. Consider expanding the investigation."
        )

    if limitations:
        next_steps.append(
            "Review the investigation limitations before drawing "
            "a conclusion."
        )

    # Preserve the correlation findings and add investigation guidance.
    investigation_result = {
        "alert_id": alert.id,
        "investigation_status": "COMPLETED",
        "lookback_hours": lookback_hours,
        "correlation": correlation_result,
        "next_steps": next_steps,
        "limitations": limitations,
    }

    # Record who initiated the investigation and which alert was examined.
    record_audit(
        db=db,
        tenant_id=alert.tenant_id,
        actor_user_id=current_user.id,
        action="ALERT_INVESTIGATION_COMPLETED",
        target_type="alert",
        target_id=alert.id,
        details={
            "related_event_count": related_event_count,
            "related_alert_count": related_alert_count,
            "lookback_hours": lookback_hours,
        },
    )

    db.commit()

    return investigation_result

# Register the actions when this module is loaded.
# The registry can then execute them by their names.
action_registry.register(
    "correlate",
    _correlate_action,
)

action_registry.register(
    "investigate",
    _investigate_action,
)

def investigate_alert(
    db: Session,
    alert: Alert,
    current_user: User,
    lookback_hours: int = 24,
) -> dict:
    """
    Public entry point for investigating an alert.

    API endpoints should call this function instead of directly
    accessing the internal investigation handler.
    """

    return action_registry.execute(
        action_name="investigate",
        db=db,
        alert=alert,
        current_user=current_user,
        parameters={
            "lookback_hours": lookback_hours,
        },
    )