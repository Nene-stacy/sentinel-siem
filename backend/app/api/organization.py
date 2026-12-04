"""The signed-in user's organization."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.tenant import get_db
from app.models.organization import Organization
from app.models.user import User


router = APIRouter(prefix="/api/v1/organization", tags=["Organization"])


@router.get("")
def get_my_organization(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    organization = db.get(Organization, current_user.organization_id)

    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found")

    return {
        "id": organization.id,
        "name": organization.name,
        "slug": organization.slug,
        "created_at": organization.created_at,
    }
