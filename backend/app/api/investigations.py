
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.permissions import require_roles
from app.core.tenant import get_db
from app.models.user import User
from app.services.alert_workflow import get_organization_alert
from app.services.soar.action_registry import action_registry
from app.services.soar.investigation import investigate_alert

router = APIRouter(
    prefix="/api/v1/investigations",
    tags=["Investigations"],
)

@router.get("/actions")
def list_soar_actions(
    current_user: User = Depends(
        require_roles("ORG_ADMIN", "ANALYST")
    ),
):
    """
    List the actions available in SEER's SOAR engine.

    This also tells us which actions have registered implementations.
    """

    return action_registry.get_available_actions()

@router.post("/alerts/{alert_id}")
def investigate_existing_alert(
    alert_id: int,
    lookback_hours: int = Query(
        default=24,
        ge=1,
        le=168,
        description="How many hours of historical activity to examine.",
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("ORG_ADMIN", "ANALYST")
    ),
):
    """
    Start an investigation for an existing alert.

    The alert lookup is restricted to the authenticated user's
    organization so one tenant cannot investigate another tenant's data.
    """

    alert = get_organization_alert(
        db=db,
        alert_id=alert_id,
        organization_id=current_user.organization_id,
    )

    return investigate_alert(
        db=db,
        alert=alert,
        current_user=current_user,
        lookback_hours=lookback_hours,
    )