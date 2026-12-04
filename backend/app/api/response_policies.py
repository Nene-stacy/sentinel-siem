"""Manage the policies that let SEER respond to alerts automatically."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.permissions import ANALYST, ORG_ADMIN, VIEWER, require_roles
from app.core.tenant import get_db
from app.models.response_policy import ResponsePolicy
from app.models.user import User
from app.schemas.response_policy import (
    ResponsePolicyCreate,
    ResponsePolicyRead,
    ResponsePolicyUpdate,
)
from app.services.audit import record_audit
from app.services.response_management import (
    ACTION_DEFINITIONS,
    action_registry,
)
from app.services.soar.targets import (
    normalize_agent_ids,
    resolve_integration_config,
    ACTION_PROVIDERS,
)
from app.services.soar.wazuh_provider import ALLOWED_BLOCK_COMMANDS


router = APIRouter(
    prefix="/api/v1/response-policies",
    tags=["Response Policies"],
)

READERS = (ORG_ADMIN, ANALYST, VIEWER)

# Only these keys may be stored as policy defaults.
ALLOWED_POLICY_PARAMETERS = {
    "block_ip": {"agent_ids", "command", "integration_config_id"},
    "notify": {"integration_config_id", "message"},
    "investigate": {"lookback_hours"},
    "correlate": {"lookback_hours"},
    "create_incident": set(),
    "assign": {"assigned_to"},
}


def _validate_parameters(
    db: Session,
    tenant_id: int,
    action_name: str,
    parameters: dict[str, Any],
) -> dict[str, Any]:
    allowed = ALLOWED_POLICY_PARAMETERS.get(action_name, set())
    unknown = set(parameters) - allowed

    if unknown:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"Unsupported parameters for {action_name}: "
            f"{', '.join(sorted(unknown))}.",
        )

    cleaned = dict(parameters)

    if "agent_ids" in cleaned:
        cleaned["agent_ids"] = normalize_agent_ids(cleaned["agent_ids"])

    if "command" in cleaned and cleaned["command"] not in ALLOWED_BLOCK_COMMANDS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"The active-response command {cleaned['command']!r} "
            "is not allowed.",
        )

    if cleaned.get("integration_config_id") is not None:
        resolve_integration_config(
            db,
            tenant_id,
            ACTION_PROVIDERS[action_name],
            cleaned["integration_config_id"],
        )

    return cleaned


def _serialize(policy: ResponsePolicy) -> ResponsePolicyRead:
    definition = ACTION_DEFINITIONS[policy.action_name]
    read = ResponsePolicyRead.model_validate(policy)
    read.parameters = policy.parameters or {}
    read.requires_human_approval = (
        definition.requires_approval or not policy.auto_execute
    )
    return read


def _get_policy(db: Session, tenant_id: int, policy_id: int) -> ResponsePolicy:
    policy = (
        db.query(ResponsePolicy)
        .filter(
            ResponsePolicy.id == policy_id,
            ResponsePolicy.tenant_id == tenant_id,
        )
        .first()
    )

    if policy is None:
        raise HTTPException(404, "Response policy not found.")

    return policy


@router.get("/", response_model=list[ResponsePolicyRead])
def list_policies(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*READERS)),
):
    policies = (
        db.query(ResponsePolicy)
        .filter(ResponsePolicy.tenant_id == current_user.organization_id)
        .order_by(ResponsePolicy.id.asc())
        .all()
    )

    return [_serialize(policy) for policy in policies]


@router.post(
    "/",
    response_model=ResponsePolicyRead,
    status_code=status.HTTP_201_CREATED,
)
def create_policy(
    payload: ResponsePolicyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    action_name = payload.action_name.strip().lower()

    if action_name not in ACTION_DEFINITIONS:
        raise HTTPException(422, "Unknown response action.")

    if not action_registry.is_implemented(action_name):
        raise HTTPException(
            422,
            f"The {action_name} action is not implemented yet.",
        )

    tenant_id = current_user.organization_id

    policy = ResponsePolicy(
        tenant_id=tenant_id,
        action_name=action_name,
        rule_name=payload.rule_name.strip(),
        enabled=payload.enabled,
        auto_execute=payload.auto_execute,
        minimum_severity=payload.minimum_severity,
        parameters=_validate_parameters(
            db, tenant_id, action_name, payload.parameters
        ),
    )

    db.add(policy)

    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            409,
            "A policy for this rule and action already exists.",
        )

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="RESPONSE_POLICY_CREATED",
        target_type="response_policy",
        target_id=str(policy.id),
        details=payload.model_dump(),
    )

    db.commit()
    db.refresh(policy)

    return _serialize(policy)


@router.patch("/{policy_id}", response_model=ResponsePolicyRead)
def update_policy(
    policy_id: int,
    payload: ResponsePolicyUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    tenant_id = current_user.organization_id
    policy = _get_policy(db, tenant_id, policy_id)
    changes = payload.model_dump(exclude_unset=True)

    if "parameters" in changes and changes["parameters"] is not None:
        changes["parameters"] = _validate_parameters(
            db, tenant_id, policy.action_name, changes["parameters"]
        )

    for key, value in changes.items():
        if value is not None:
            setattr(policy, key, value)

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="RESPONSE_POLICY_UPDATED",
        target_type="response_policy",
        target_id=str(policy.id),
        details=changes,
    )

    db.commit()
    db.refresh(policy)

    return _serialize(policy)


@router.delete("/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    tenant_id = current_user.organization_id
    policy = _get_policy(db, tenant_id, policy_id)

    record_audit(
        db=db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="RESPONSE_POLICY_DELETED",
        target_type="response_policy",
        target_id=str(policy.id),
        details={
            "action_name": policy.action_name,
            "rule_name": policy.rule_name,
        },
    )

    db.delete(policy)
    db.commit()
