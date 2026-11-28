
"""
SEER automated response engine.

Evaluates company response policies against new alerts,
uses AI for supporting analysis, and submits qualifying
actions through the existing Response Management workflow.

Company policies control automation. AI does not authorize actions.
"""

import logging

from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.response_policy import ResponsePolicy
from app.models.response_action import ResponseAction

from app.services.response_management import (
    create_response_request,
    execute_response_request,
)
from app.services.ai_analysis import (
    get_automated_response_recommendation,
)

logger = logging.getLogger(__name__)


def get_value(item, key, default=None):
    """Read a value from either a dictionary or an object."""
    if isinstance(item, dict):
        return item.get(key, default)

    return getattr(item, key, default)


def evaluate_automated_responses(
    db: Session,
    alert: Alert,
) -> list[dict]:
    """
    Evaluate enabled company policies for an alert.

    Matching policies create response requests.
    Approved requests execute automatically.
    Requests requiring approval remain pending.
    """

    if not alert or not alert.tenant_id:
        return []

    # 1. Retrieve policies belonging to this organisation.
    policies = (
        db.query(ResponsePolicy)
        .filter(
            ResponsePolicy.tenant_id == alert.tenant_id,
            ResponsePolicy.enabled.is_(True),
        )
        .all()
    )

    if not policies:
        return []

    # 2. Ask AI to analyse the alert once.
    # Automation must still work if AI is unavailable.
    ai_result = None

    try:
        ai_result = get_automated_response_recommendation(
            db,
            alert,
        )
    except Exception:
        logger.exception(
            "AI recommendation failed for alert %s",
            alert.id,
        )

    recommendations = (
        get_value(ai_result, "recommended_actions", []) or []
        if ai_result
        else []
    )

    submitted_actions = []

    # 3. Evaluate each enabled company policy.
    for policy in policies:

        # Match the detection rule.
        if policy.rule_name not in ("*", alert.rule_name):
            continue

        # Enforce the company's minimum severity.
        if alert.severity < policy.minimum_severity:
            continue

        # 4. Prevent duplicate automated requests.
        existing_response = (
            db.query(ResponseAction)
            .filter(
                ResponseAction.tenant_id == alert.tenant_id,
                ResponseAction.alert_id == alert.id,
                ResponseAction.action_name == policy.action_name,
                ResponseAction.source == "AUTOMATED",
            )
            .first()
        )

        if existing_response:
            continue

        # 5. Attach AI reasoning when it recommends this action.
        matching_recommendation = next(
            (
                item
                for item in recommendations
                if get_value(
                    item,
                    "action_type",
                    get_value(item, "action_name"),
                ) == policy.action_name
            ),
            None,
        )

        parameters = {
            "trigger": "detection_alert",
            "alert_id": alert.id,
            "policy_id": policy.id,
        }

        if matching_recommendation:
            parameters["ai_recommendation"] = {
                "description": get_value(
                    matching_recommendation,
                    "description",
                ),
                "rationale": get_value(
                    matching_recommendation,
                    "rationale",
                ),
                "risk_level": get_value(
                    matching_recommendation,
                    "risk_level",
                ),
                "assessment": get_value(
                    ai_result,
                    "assessment",
                ),
                "confidence": get_value(
                    ai_result,
                    "confidence",
                ),
            }

        try:
            # 6. Submit through existing Response Management.
            response = create_response_request(
                db=db,
                alert_id=alert.id,
                tenant_id=alert.tenant_id,
                action_name=policy.action_name,
                source="AUTOMATED",
                requested_by=None,
                parameters=parameters,
            )

            response_status = getattr(
                response.status,
                "value",
                response.status,
            )

            # 7. Execute only when Response Management
            # has approved the request.
            if response_status == "APPROVED":
                execute_response_request(
                    db=db,
                    tenant_id=alert.tenant_id,
                    response_action_id=response.id,
                )

                db.refresh(response)

            response_status = getattr(
                response.status,
                "value",
                response.status,
            )

            submitted_actions.append({
                "action": policy.action_name,
                "response_id": response.id,
                "status": response_status,
            })

        except Exception:
            db.rollback()

            logger.exception(
                "Automated response failed for alert %s, policy %s",
                alert.id,
                policy.id,
            )

            submitted_actions.append({
                "action": policy.action_name,
                "policy_id": policy.id,
                "status": "FAILED",
            })

    return submitted_actions
