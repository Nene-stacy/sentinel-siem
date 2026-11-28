
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.incident import Incident
from app.models.response_action import ResponseAction
from app.models.response_approval import ResponseApproval
from app.models.response_policy import ResponsePolicy
from app.models.user import User

from app.services.audit import record_audit
from app.services.soar.action_registry import (
    ACTION_DEFINITIONS,
    action_registry,
)


@dataclass
class SystemActor:
    """
    Represents SEER when an automated response is executed.

    This is an execution context, not a real database user.
    """

    id: None
    organization_id: int
    role: str = "SYSTEM"


def create_response_request(
    db: Session,
    tenant_id: int,
    action_name: str,
    alert_id: int,
    source: str,
    parameters: dict[str, Any] | None = None,
    requested_by: int | None = None,
    incident_id: int | None = None,
) -> ResponseAction:
    """Create a human or automated response request."""

    source = source.upper()
    action_name = action_name.lower()

    if source not in ("HUMAN", "AUTOMATED"):
        raise HTTPException(400, "Invalid response source.")

    definition = ACTION_DEFINITIONS.get(action_name)

    if not definition:
        raise HTTPException(400, "Unknown response action.")

    if source == "HUMAN" and requested_by is None:
        raise HTTPException(
            400,
            "A human response requires a requester.",
        )

    requester = None

    if requested_by is not None:
        requester = (
            db.query(User)
            .filter(
                User.id == requested_by,
                User.organization_id == tenant_id,
                User.is_active.is_(True),
            )
            .first()
        )

        if not requester:
            raise HTTPException(404, "Requester not found.")

    # Verify that the alert belongs to this organization.
    alert = (
        db.query(Alert)
        .filter(
            Alert.id == alert_id,
            Alert.tenant_id == tenant_id,
        )
        .first()
    )

    if not alert:
        raise HTTPException(404, "Alert not found.")

    # An incident is optional, but must belong to the same organization.
    if incident_id is not None:
        incident = (
            db.query(Incident)
            .filter(
                Incident.id == incident_id,
                Incident.tenant_id == tenant_id,
            )
            .first()
        )

        if not incident:
            raise HTTPException(404, "Incident not found.")

    # Automated requests must have an enabled matching policy.
    policy = None

    if source == "AUTOMATED":
        # Prefer an exact detection-rule match.
        policy = (
            db.query(ResponsePolicy)
            .filter(
                ResponsePolicy.tenant_id == tenant_id,
                ResponsePolicy.action_name == action_name,
                ResponsePolicy.enabled.is_(True),
                ResponsePolicy.rule_name == alert.rule_name,
            )
            .first()
        )

        # Fall back to the organization's wildcard policy.
        if policy is None:
            policy = (
                db.query(ResponsePolicy)
                .filter(
                    ResponsePolicy.tenant_id == tenant_id,
                    ResponsePolicy.action_name == action_name,
                    ResponsePolicy.enabled.is_(True),
                    ResponsePolicy.rule_name == "*",
                )
                .first()
            )

        if policy is None:
            raise HTTPException(
                403,
                "No matching automated response policy is enabled.",
            )

        try:
            severity = int(alert.severity)
        except (TypeError, ValueError):
            raise HTTPException(
                400,
                "The alert has an invalid severity value.",
            )

        if severity < policy.minimum_severity:
            raise HTTPException(
                403,
                "Alert severity does not meet the response policy threshold.",
            )

    # Destructive actions always require human approval.
    approval_required = definition.requires_approval

    # Automated actions execute without approval only when
    # the organization's policy explicitly enables auto-execution.
    if source == "AUTOMATED" and policy is not None:
        if not policy.auto_execute:
            approval_required = True

    initial_status = (
        "PENDING_APPROVAL"
        if approval_required
        else "APPROVED"
    )

    response = ResponseAction(
        tenant_id=tenant_id,
        alert_id=alert_id,
        incident_id=incident_id,
        action_name=action_name,
        source=source,
        status=initial_status,
        parameters=parameters or {},
        requested_by=requested_by,
    )

    db.add(response)
    db.flush()

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=requested_by,
        action="RESPONSE_REQUESTED",
        target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": action_name,
            "source": source,
            "alert_id": alert_id,
            "incident_id": incident_id,
            "status": initial_status,
        },
    )

    db.commit()
    db.refresh(response)

    return response


def decide_response_request(
    db: Session,
    tenant_id: int,
    response_action_id: int,
    reviewer_id: int,
    decision: str,
    comments: str | None = None,
) -> ResponseAction:
    """Record an approval or rejection decision."""

    decision = decision.upper()

    if decision not in ("APPROVED", "REJECTED"):
        raise HTTPException(400, "Invalid approval decision.")

    reviewer = (
        db.query(User)
        .filter(
            User.id == reviewer_id,
            User.organization_id == tenant_id,
            User.is_active.is_(True),
        )
        .first()
    )

    if not reviewer:
        raise HTTPException(404, "Reviewer not found.")

    response = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.id == response_action_id,
            ResponseAction.tenant_id == tenant_id,
        )
        .with_for_update()
        .first()
    )

    if not response:
        raise HTTPException(404, "Response request not found.")

    if response.status != "PENDING_APPROVAL":
        raise HTTPException(
            409,
            "This response is no longer awaiting approval.",
        )

    if response.requested_by == reviewer_id:
        raise HTTPException(
            403,
            "You cannot approve or reject your own response request.",
        )

    approval = ResponseApproval(
        tenant_id=tenant_id,
        response_action_id=response.id,
        reviewer_id=reviewer_id,
        decision=decision,
        comments=comments,
    )

    db.add(approval)

    response.status = decision

    if decision == "APPROVED":
        response.approved_by = reviewer_id
        response.approved_at = approval.decided_at

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=reviewer_id,
        action=f"RESPONSE_{decision}",
        target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": response.action_name,
            "comments": comments,
        },
    )

    db.commit()
    db.refresh(response)

    return response


def execute_response_request(
    db: Session,
    tenant_id: int,
    response_action_id: int,
) -> ResponseAction:
    """Execute an approved response through the existing SOAR registry."""

    response = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.id == response_action_id,
            ResponseAction.tenant_id == tenant_id,
        )
        .with_for_update()
        .first()
    )

    if not response:
        raise HTTPException(404, "Response request not found.")

    if response.status != "APPROVED":
        raise HTTPException(
            409,
            "Only approved responses can be executed.",
        )

    alert = (
        db.query(Alert)
        .filter(
            Alert.id == response.alert_id,
            Alert.tenant_id == tenant_id,
        )
        .first()
    )

    if not alert:
        raise HTTPException(
            404,
            "Associated alert not found.",
        )

    requester = None

    if response.requested_by is not None:
        requester = (
            db.query(User)
            .filter(
                User.id == response.requested_by,
                User.organization_id == tenant_id,
            )
            .first()
        )

    # Automated responses execute as SEER, not as a fabricated user.
    actor = requester or SystemActor(
        id=None,
        organization_id=tenant_id,
    )

    response.status = "EXECUTING"
    response.started_at = datetime.now(timezone.utc)

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=requester.id if requester else None,
        action="RESPONSE_EXECUTION_STARTED",
        target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": response.action_name,
            "source": response.source,
        },
    )

    # Commit execution state before invoking an action.
    db.commit()

    try:
        action_parameters = dict(response.parameters or {})

        if response.incident_id is not None:
            action_parameters.setdefault(
                "incident_id",
                response.incident_id,
            )

        result = action_registry.execute(
            action_name=response.action_name,
            db=db,
            alert=alert,
            current_user=actor,
            parameters=action_parameters,
            approval_verified=True,
        )

        # Save the incident created by the automated action
        # against the response record as well.
        if (
            response.action_name == "create_incident"
            and isinstance(result, dict)
            and result.get("incident_id") is not None
        ):
            response.incident_id = result["incident_id"]

        response.status = "SUCCEEDED"
        response.execution_result = result or {}
        response.error_message = None

    except Exception as exc:
        db.rollback()

        response = (
            db.query(ResponseAction)
            .filter(
                ResponseAction.id == response_action_id,
                ResponseAction.tenant_id == tenant_id,
            )
            .with_for_update()
            .first()
        )

        response.status = "FAILED"
        response.error_message = str(exc)[:2000]
        response.execution_result = None

    response.completed_at = datetime.now(timezone.utc)

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=requester.id if requester else None,
        action=f"RESPONSE_{response.status}",
        target_type="response_action",
        target_id=str(response.id),
        details={
            "action_name": response.action_name,
            "source": response.source,
            "error": response.error_message,
        },
    )

    db.commit()
    db.refresh(response)

    return response
