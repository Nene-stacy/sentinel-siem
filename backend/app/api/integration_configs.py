"""Manage outbound integrations SEER uses to carry out responses."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.permissions import ORG_ADMIN, require_roles
from app.core.tenant import get_db
from app.models.integration_config import IntegrationConfig
from app.models.user import User
from app.schemas.response_policy import (
    IntegrationConfigCreate,
    IntegrationConfigRead,
    IntegrationTestResult,
)
from app.services.audit import record_audit
from app.services.integration_config_service import (
    create_integration_config,
    deactivate_integration_config,
    get_integration_config,
    list_integration_configs,
)
from app.services.soar.targets import build_credentials
from app.services.soar.wazuh_provider import wazuh_provider


router = APIRouter(
    prefix="/api/v1/integrations/configs",
    tags=["Integration Configs"],
)


def _serialize(config: IntegrationConfig) -> IntegrationConfigRead:
    return IntegrationConfigRead(
        id=config.id,
        organization_id=config.organization_id,
        provider=config.provider,
        name=config.name,
        base_url=config.base_url,
        username=config.username,
        has_secret=bool(config.encrypted_secret),
        verify_tls=config.verify_tls,
        is_active=config.is_active,
        created_at=config.created_at,
        updated_at=config.updated_at,
    )


@router.post(
    "/",
    response_model=IntegrationConfigRead,
    status_code=status.HTTP_201_CREATED,
)
def create_config(
    payload: IntegrationConfigCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    try:
        config = create_integration_config(
            db=db,
            organization_id=current_user.organization_id,
            provider=payload.provider,
            name=payload.name,
            base_url=payload.base_url,
            username=payload.username,
            secret=payload.secret,
            verify_tls=payload.verify_tls,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "An integration with this name already exists.")

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="INTEGRATION_CONFIG_CREATED",
        target_type="integration_config",
        target_id=str(config.id),
        details={
            "provider": config.provider,
            "name": config.name,
            "base_url": config.base_url,
            "verify_tls": config.verify_tls,
        },
    )
    db.commit()

    return _serialize(config)


@router.get("/", response_model=list[IntegrationConfigRead])
def list_configs(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    return [
        _serialize(config)
        for config in list_integration_configs(db, current_user.organization_id)
    ]


@router.delete("/{config_id}", response_model=IntegrationConfigRead)
def deactivate_config(
    config_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    config = deactivate_integration_config(
        db, current_user.organization_id, config_id
    )

    if config is None:
        raise HTTPException(404, "Integration config not found.")

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="INTEGRATION_CONFIG_DEACTIVATED",
        target_type="integration_config",
        target_id=str(config.id),
    )
    db.commit()

    return _serialize(config)


@router.post("/{config_id}/test", response_model=IntegrationTestResult)
def test_config(
    config_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """Check SEER can authenticate to a Wazuh manager without acting."""

    config = get_integration_config(db, current_user.organization_id, config_id)

    if config is None:
        raise HTTPException(404, "Integration config not found.")

    if config.provider != "wazuh":
        raise HTTPException(
            422,
            "Connection tests are available for Wazuh integrations. "
            "Test a webhook by running a notify response.",
        )

    result = wazuh_provider.test_connection(build_credentials(config))

    return IntegrationTestResult(success=result.success, message=result.message)
