
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.permissions import (
    ANALYST,
    ORG_ADMIN,
    VIEWER,
    require_roles,
)
from app.core.tenant import get_db
from app.models.alert import Alert
from app.models.event import Event
from app.models.user import User
from app.schemas.alert import AlertIngest, AlertResponse


router = APIRouter(
    prefix="/api/v1/alerts",
    tags=["Alerts"],
)


@router.post("/", response_model=AlertResponse)
def ingest_alert(
    payload: AlertIngest,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(ORG_ADMIN, ANALYST)
    ),
):
    # If an event is attached, verify it belongs to this tenant.
    if payload.event_id is not None:
        event = db.query(Event).filter(
            Event.id == payload.event_id,
            Event.tenant_id == current_user.organization_id,
        ).first()

        if event is None:
            raise HTTPException(
                status_code=404,
                detail="Event not found",
            )

    # Basic duplicate check for alerts with a source ID.
    if payload.source_alert_id is not None:
        existing = db.query(Alert).filter(
            Alert.tenant_id == current_user.organization_id,
            Alert.source == payload.source,
            Alert.source_alert_id == payload.source_alert_id,
        ).first()

        if existing is not None:
            return existing

    alert = Alert(
        tenant_id=current_user.organization_id,
        event_id=payload.event_id,
        alert_type="SOURCE",
        source=payload.source,
        source_alert_id=payload.source_alert_id,
        rule_name=payload.rule_name,
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        status="OPEN",
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert


@router.get("/", response_model=list[AlertResponse])
def list_alerts(
    status: str | None = Query(default=None, max_length=30),
    source: str | None = Query(default=None, max_length=50),
    alert_type: str | None = Query(default=None, max_length=30),
    severity: int | None = Query(default=None, ge=1, le=5),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles(ORG_ADMIN, ANALYST, VIEWER)
    ),
):
    query = db.query(Alert).filter(
        Alert.tenant_id == current_user.organization_id
    )

    if status is not None:
        query = query.filter(Alert.status == status.upper())

    if source is not None:
        query = query.filter(Alert.source == source)

    if alert_type is not None:
        query = query.filter(Alert.alert_type == alert_type.upper())

    if severity is not None:
        query = query.filter(Alert.severity == severity)

    return (
        query.order_by(Alert.created_at.desc(), Alert.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.get("/stats")
def alert_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """
    True totals for the dashboard, counted in the database rather than by
    the length of a page.

    The list endpoint above is paginated (at most 100 rows a call), so a
    dashboard that counted what it returned could never show more than a
    page. These are COUNT/GROUP BY queries, so they stay cheap no matter
    how many alerts a tenant has.
    """

    tenant = Alert.tenant_id == current_user.organization_id

    total = db.query(func.count(Alert.id)).filter(tenant).scalar() or 0

    by_status = {
        str(status): int(count)
        for status, count in db.query(Alert.status, func.count(Alert.id))
        .filter(tenant)
        .group_by(Alert.status)
        .all()
    }

    severity_counts = {
        int(severity): int(count)
        for severity, count in db.query(Alert.severity, func.count(Alert.id))
        .filter(tenant)
        .group_by(Alert.severity)
        .all()
    }

    sources = (
        db.query(func.count(func.distinct(Alert.source))).filter(tenant).scalar() or 0
    )

    return {
        "total": int(total),
        "open": by_status.get("OPEN", 0),
        "acknowledged": by_status.get("ACKNOWLEDGED", 0),
        "resolved": by_status.get("RESOLVED", 0),
        "closed": by_status.get("CLOSED", 0),
        "by_status": by_status,
        # Always the five severity buckets, zero-filled, so the UI can render
        # them without guessing which levels are present.
        "by_severity": {str(level): severity_counts.get(level, 0) for level in range(1, 6)},
        "sources": int(sources),
    }


@router.post("/{alert_id}/explain", response_model=AlertResponse)
def explain_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(ORG_ADMIN, ANALYST)),
):
    """
    Ask the local model to read this alert now.

    Every alert is read automatically when it is raised, so this is for
    the cases where that could not happen: the model was not running, or
    it timed out. It is also how someone gets a fresh reading after the
    alert has gathered more events.
    """

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id, Alert.tenant_id == user.organization_id)
        .first()
    )

    if alert is None:
        raise HTTPException(404, "Alert not found.")

    from app.services.automated_response import _store_ai_reading

    # Clear the stored reading so a fresh one is taken rather than the
    # existing one being handed straight back.
    alert.ai_recommendation = None
    _store_ai_reading(db, alert)

    if alert.ai_recommendation is None:
        raise HTTPException(
            503,
            "SEER's AI model could not be reached. Check that Ollama is "
            "running and that AI_ENABLED is on.",
        )

    db.refresh(alert)

    return alert
