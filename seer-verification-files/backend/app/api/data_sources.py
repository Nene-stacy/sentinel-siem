"""Connect, monitor and revoke the devices and tools SEER watches."""

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.core.permissions import ANALYST, ORG_ADMIN, VIEWER, require_roles
from app.core.tenant import get_db
from app.models.data_source import DataSource
from app.models.event import Event
from app.schemas.event import EventResponse
from app.models.integration_credential import IntegrationCredential
from app.models.user import User
from app.services.audit import record_audit
from app.services.data_sources import (
    PRODUCTS,
    create_data_source,
    credential_name,
)
from app.services.integration_credentials import create_integration_credential


router = APIRouter(prefix="/api/v1/data-sources", tags=["Data Sources"])

READERS = (ORG_ADMIN, ANALYST, VIEWER)


class DataSourceCreate(BaseModel):
    product: str = Field(min_length=2, max_length=50)
    name: str = Field(min_length=1, max_length=100)
    hostname: str | None = Field(default=None, max_length=255)
    location: str | None = Field(default=None, max_length=255)

    @field_validator("name", "hostname", "location")
    @classmethod
    def strip(cls, value):
        if value is None:
            return None

        value = value.strip()
        return value or None


class DataSourceRead(BaseModel):
    id: int
    name: str
    product: str
    product_label: str
    category: str
    source_type: str
    hostname: str | None
    location: str | None
    key_prefix: str
    key_active: bool
    created_at: datetime
    events_received: int
    last_event_at: datetime | None
    last_event_summary: str | None
    last_test_at: datetime | None
    last_test_ip: str | None
    last_seen_ip: str | None
    ingest_path: str


class DataSourceCreated(DataSourceRead):
    # Returned once, at creation or rotation.
    api_key: str


def _ingest_path(source: DataSource) -> str:
    if source.source_type == "wazuh":
        return "/api/v1/integrations/wazuh/alerts"

    return f"/api/v1/ingest/{source.source_type}"


def _serialize(source: DataSource, credential: IntegrationCredential) -> dict:
    product = PRODUCTS.get(source.product)

    return {
        "id": source.id,
        "name": source.name,
        "product": source.product,
        "product_label": product.label if product else source.product,
        "category": product.category if product else "other",
        "source_type": source.source_type,
        "hostname": source.hostname,
        "location": source.location,
        "key_prefix": credential.key_prefix,
        "key_active": credential.is_active,
        "created_at": source.created_at,
        "events_received": source.events_received or 0,
        "last_event_at": source.last_event_at,
        "last_event_summary": source.last_event_summary,
        "last_test_at": source.last_test_at,
        "last_test_ip": source.last_test_ip,
        "last_seen_ip": source.last_seen_ip,
        "ingest_path": _ingest_path(source),
    }


def _get(db: Session, organization_id: int, source_id: int):
    row = (
        db.query(DataSource, IntegrationCredential)
        .join(IntegrationCredential, IntegrationCredential.id == DataSource.credential_id)
        .filter(
            DataSource.id == source_id,
            DataSource.organization_id == organization_id,
        )
        .first()
    )

    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Data source not found.")

    return row


@router.get("/products")
def list_products(
    current_user: User = Depends(require_roles(*READERS)),
):
    """Devices and tools SEER knows how to connect."""

    return [
        {
            "id": product.id,
            "label": product.label,
            "category": product.category,
            "source_type": product.source_type,
        }
        for product in PRODUCTS.values()
    ]


@router.get("/", response_model=list[DataSourceRead])
def list_data_sources(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*READERS)),
):
    rows = (
        db.query(DataSource, IntegrationCredential)
        .join(IntegrationCredential, IntegrationCredential.id == DataSource.credential_id)
        .filter(DataSource.organization_id == current_user.organization_id)
        .order_by(DataSource.created_at.desc())
        .all()
    )

    return [_serialize(source, credential) for source, credential in rows]


@router.get("/{source_id}", response_model=DataSourceRead)
def get_data_source(
    source_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*READERS)),
):
    source, credential = _get(db, current_user.organization_id, source_id)
    return _serialize(source, credential)


@router.get("/{source_id}/events", response_model=list[EventResponse])
def get_data_source_events(
    source_id: int,
    limit: int = 10,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*READERS)),
):
    """The latest events this device actually delivered: proof of real logs."""

    source, _ = _get(db, current_user.organization_id, source_id)

    return (
        db.query(Event)
        .filter(
            Event.tenant_id == current_user.organization_id,
            Event.data_source_id == source.id,
        )
        .order_by(Event.timestamp.desc(), Event.id.desc())
        .limit(max(1, min(limit, 50)))
        .all()
    )


@router.post(
    "/",
    response_model=DataSourceCreated,
    status_code=status.HTTP_201_CREATED,
)
def add_data_source(
    payload: DataSourceCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    if payload.product not in PRODUCTS:
        raise HTTPException(422, "Unknown product.")

    source, raw_key = create_data_source(
        db=db,
        organization_id=current_user.organization_id,
        created_by=current_user.id,
        product_id=payload.product,
        name=payload.name,
        hostname=payload.hostname,
        location=payload.location,
    )

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="DATA_SOURCE_CONNECTED",
        target_type="data_source",
        target_id=str(source.id),
        details={"name": source.name, "product": source.product},
    )
    db.commit()

    source, credential = _get(db, current_user.organization_id, source.id)

    return {**_serialize(source, credential), "api_key": raw_key}


@router.post("/{source_id}/rotate-key", response_model=DataSourceCreated)
def rotate_key(
    source_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """Issue a new key (e.g. it was lost or leaked). The old key stops working."""

    source, old_credential = _get(db, current_user.organization_id, source_id)

    new_credential, raw_key = create_integration_credential(
        db=db,
        organization_id=current_user.organization_id,
        name=credential_name(
            source.name,
            PRODUCTS[source.product].label if source.product in PRODUCTS else source.product,
        ),
        provider=old_credential.provider,
    )

    old_credential.is_active = False
    source.credential_id = new_credential.id

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="DATA_SOURCE_KEY_ROTATED",
        target_type="data_source",
        target_id=str(source.id),
    )
    db.commit()

    source, credential = _get(db, current_user.organization_id, source_id)

    return {**_serialize(source, credential), "api_key": raw_key}


@router.post("/{source_id}/revoke", response_model=DataSourceRead)
def revoke_data_source(
    source_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """Disconnect a device. Its history stays; its key stops working."""

    source, credential = _get(db, current_user.organization_id, source_id)
    credential.is_active = False

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="DATA_SOURCE_REVOKED",
        target_type="data_source",
        target_id=str(source.id),
    )
    db.commit()

    return _serialize(source, credential)
