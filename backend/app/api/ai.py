
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.permissions import require_roles
from app.core.tenant import get_db
from app.models.user import User
from app.schemas.ai import AIAlertAnalysisResponse
from app.services.alert_workflow import get_organization_alert
from app.services.ai_analysis import analyze_alert


router = APIRouter(
    prefix="/api/v1/ai",
    tags=["AI Investigation"],
)


@router.post(
    "/alerts/{alert_id}/analyze",
    response_model=AIAlertAnalysisResponse,
)
def analyze_security_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles("ORG_ADMIN", "ANALYST")
    ),
):
    """Analyze an alert using SEER's private AI service."""

    alert = get_organization_alert(
        db,
        alert_id,
        current_user.organization_id,
    )

    return analyze_alert(
        db,
        alert,
        current_user,
    )
