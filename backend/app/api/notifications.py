"""Who SEER tells when it finds something, and proof that it can reach them."""

import re

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy.orm import Session

from app.core import notification_config as config
from app.core.permissions import ANALYST, ORG_ADMIN, VIEWER, require_roles
from app.core.tenant import get_db
from app.models.notification import NotificationDelivery, NotificationRecipient
from app.models.user import User
from app.services.audit import record_audit
from app.services.notifications import send_test_message

router = APIRouter(prefix="/api/v1/notifications", tags=["Notifications"])

READERS = (ORG_ADMIN, ANALYST, VIEWER)

# Deliberately loose: the point is to catch a typo, not to be the final
# word on what an address may look like. The mail server decides that.
EMAIL_SHAPE = re.compile(r"^[^@\s]+@[^@\s.]+\.[^@\s]+$")

# International format only. A local number works until the gateway or the
# SEER server moves country, and then it silently stops.
PHONE_SHAPE = re.compile(r"^\+[1-9]\d{7,14}$")


class RecipientIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str | None = None
    phone: str | None = None
    minimum_severity: int = Field(default=3, ge=1, le=5)
    on_alert: bool = True
    on_approval: bool = True
    enabled: bool = True

    @field_validator("email", "phone", mode="before")
    @classmethod
    def blank_is_none(cls, value):
        if isinstance(value, str) and not value.strip():
            return None

        return value.strip() if isinstance(value, str) else value

    @field_validator("email")
    @classmethod
    def check_email(cls, value):
        if value and not EMAIL_SHAPE.match(value):
            raise ValueError("That does not look like an email address.")

        return value

    @field_validator("phone")
    @classmethod
    def check_phone(cls, value):
        if value and not PHONE_SHAPE.match(value):
            raise ValueError(
                "Use international format, starting with + and the country "
                "code, for example +2348012345678."
            )

        return value

    @model_validator(mode="after")
    def needs_an_address(self):
        if not self.email and not self.phone:
            raise ValueError("Give an email address, a mobile number, or both.")

        return self


class RecipientUpdate(RecipientIn):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    minimum_severity: int | None = Field(default=None, ge=1, le=5)
    on_alert: bool | None = None
    on_approval: bool | None = None
    enabled: bool | None = None

    @model_validator(mode="after")
    def needs_an_address(self):
        # On an update the address may be unchanged, so this is checked
        # against the stored row instead.
        return self


def _serialize(recipient: NotificationRecipient) -> dict:
    return {
        "id": recipient.id,
        "name": recipient.name,
        "email": recipient.email,
        "phone": recipient.phone,
        "minimum_severity": recipient.minimum_severity,
        "on_alert": recipient.on_alert,
        "on_approval": recipient.on_approval,
        "enabled": recipient.enabled,
        "created_at": recipient.created_at,
    }


def _get(db: Session, tenant_id: int, recipient_id: int) -> NotificationRecipient:
    recipient = (
        db.query(NotificationRecipient)
        .filter(
            NotificationRecipient.id == recipient_id,
            NotificationRecipient.tenant_id == tenant_id,
        )
        .first()
    )

    if recipient is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Recipient not found.")

    return recipient


@router.get("/status")
def channel_status(user: User = Depends(require_roles(*READERS))) -> dict:
    """
    Which channels this SEER server can actually use.

    Lets the dashboard say "email is not set up on this server" instead of
    accepting an address that will never receive anything.
    """

    return {
        "email_configured": config.EMAIL_ENABLED,
        "sms_configured": config.SMS_ENABLED,
        "sms_provider": config.SMS_PROVIDER,
        "minimum_severity": config.DEFAULT_MINIMUM_SEVERITY,
        "max_messages_per_hour": config.MAX_MESSAGES_PER_HOUR,
        "public_url_set": bool(config.PUBLIC_URL),
    }


@router.get("/recipients")
def list_recipients(
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*READERS)),
) -> list[dict]:
    recipients = (
        db.query(NotificationRecipient)
        .filter(NotificationRecipient.tenant_id == user.organization_id)
        .order_by(NotificationRecipient.name.asc())
        .all()
    )

    return [_serialize(item) for item in recipients]


@router.post("/recipients", status_code=status.HTTP_201_CREATED)
def create_recipient(
    payload: RecipientIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    recipient = NotificationRecipient(
        tenant_id=user.organization_id,
        name=payload.name.strip(),
        email=payload.email,
        phone=payload.phone,
        minimum_severity=payload.minimum_severity,
        on_alert=payload.on_alert,
        on_approval=payload.on_approval,
        enabled=payload.enabled,
    )

    db.add(recipient)
    db.flush()

    record_audit(
        db=db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="NOTIFICATION_RECIPIENT_ADDED",
        target_type="notification_recipient",
        target_id=str(recipient.id),
        # The address itself is the point of the record, but it is personal
        # data, so only what is needed to audit the change is kept.
        details={
            "name": recipient.name,
            "email": bool(recipient.email),
            "phone": bool(recipient.phone),
            "minimum_severity": recipient.minimum_severity,
        },
    )

    db.commit()
    db.refresh(recipient)

    return _serialize(recipient)


@router.put("/recipients/{recipient_id}")
def update_recipient(
    recipient_id: int,
    payload: RecipientUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    recipient = _get(db, user.organization_id, recipient_id)
    changes = payload.model_dump(exclude_unset=True)

    for field in (
        "name",
        "email",
        "phone",
        "minimum_severity",
        "on_alert",
        "on_approval",
        "enabled",
    ):
        if field in changes:
            setattr(recipient, field, changes[field])

    if not recipient.email and not recipient.phone:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "A recipient needs an email address, a mobile number, or both.",
        )

    record_audit(
        db=db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="NOTIFICATION_RECIPIENT_UPDATED",
        target_type="notification_recipient",
        target_id=str(recipient.id),
        details={"fields": sorted(changes)},
    )

    db.commit()
    db.refresh(recipient)

    return _serialize(recipient)


@router.delete("/recipients/{recipient_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_recipient(
    recipient_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> None:
    recipient = _get(db, user.organization_id, recipient_id)

    record_audit(
        db=db,
        tenant_id=user.organization_id,
        actor_user_id=user.id,
        action="NOTIFICATION_RECIPIENT_REMOVED",
        target_type="notification_recipient",
        target_id=str(recipient.id),
        details={"name": recipient.name},
    )

    db.delete(recipient)
    db.commit()


@router.post("/recipients/{recipient_id}/test")
def test_recipient(
    recipient_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN)),
) -> dict:
    """
    Send a test now, so a wrong address is found today rather than during
    an incident.
    """

    recipient = _get(db, user.organization_id, recipient_id)

    return {"results": send_test_message(db, recipient)}


@router.get("/deliveries")
def list_deliveries(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(*READERS)),
) -> list[dict]:
    """What SEER has sent, so "was anyone told?" has an answer."""

    deliveries = (
        db.query(NotificationDelivery)
        .filter(NotificationDelivery.tenant_id == user.organization_id)
        .order_by(NotificationDelivery.id.desc())
        .limit(limit)
        .all()
    )

    return [
        {
            "id": item.id,
            "recipient_id": item.recipient_id,
            "kind": item.kind,
            "channel": item.channel,
            "alert_id": item.alert_id,
            "status": item.status,
            "error": item.error,
            "created_at": item.created_at,
        }
        for item in deliveries
    ]
