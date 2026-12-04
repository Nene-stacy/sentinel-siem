from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.auth import get_current_user
from app.core.permissions import ANALYST, ORG_ADMIN, require_roles
from app.core.tenant import get_db
from app.models.event import Event
from app.models.user import User
from app.schemas.event import EventResponse, SecurityEvent


router = APIRouter(
    prefix="/api/v1/events",
    tags=["Events"]
)

MAX_PAGE_SIZE = 200


@router.post("/")
def ingest_event(
    event: SecurityEvent,
    db: Session = Depends(get_db),
    # Creating events changes what detection sees, so read-only
    # viewers must not be able to do it.
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST))
):
    db_event = Event(
        tenant_id=current_user.organization_id,
        timestamp=event.timestamp,
        source=event.source,
        event_type=event.event_type,
        severity=event.severity,
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        username=event.username,
        message=event.message
    )

    db.add(db_event)
    db.commit()
    db.refresh(db_event)

    return {
        "status": "stored",
        "event_id": db_event.id
    }


def _filtered_query(
    db: Session,
    tenant_id: int,
    source: str | None,
    event_type: str | None,
    severity: int | None,
    min_severity: int | None,
    hours: int | None,
    q: str | None,
    exclude_event_type: list[str] | None = None,
):
    query = db.query(Event).filter(Event.tenant_id == tenant_id)

    if exclude_event_type:
        query = query.filter(Event.event_type.notin_(exclude_event_type))

    if source:
        query = query.filter(Event.source == source)

    if event_type:
        query = query.filter(Event.event_type == event_type)

    if severity is not None:
        query = query.filter(Event.severity == severity)

    if min_severity is not None:
        query = query.filter(Event.severity >= min_severity)

    if hours:
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
        query = query.filter(Event.timestamp >= since)

    if q:
        # Search the fields analysts look up most: IPs, users, hosts,
        # processes and the message itself.
        pattern = f"%{q.strip()[:200]}%"
        query = query.filter(
            or_(
                Event.source_ip.ilike(pattern),
                Event.destination_ip.ilike(pattern),
                Event.username.ilike(pattern),
                Event.hostname.ilike(pattern),
                Event.process_name.ilike(pattern),
                Event.process_command_line.ilike(pattern),
                Event.message.ilike(pattern),
            )
        )

    return query


@router.get("/", response_model=list[EventResponse])
def get_events(
    response: Response,
    source: str | None = None,
    event_type: str | None = None,
    severity: int | None = None,
    min_severity: int | None = Query(default=None, ge=1, le=5),
    hours: int | None = Query(default=None, ge=1, le=24 * 365),
    q: str | None = Query(default=None, max_length=200),
    exclude_event_type: list[str] | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Newest events first, one page at a time.

    The total number of matching events is returned in the
    X-Total-Count header.
    """

    query = _filtered_query(
        db,
        current_user.organization_id,
        source,
        event_type,
        severity,
        min_severity,
        hours,
        q,
        exclude_event_type,
    )

    response.headers["X-Total-Count"] = str(query.count())

    return (
        query
        .order_by(Event.timestamp.desc(), Event.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


@router.get("/facets")
def get_event_facets(
    hours: int | None = Query(default=None, ge=1, le=24 * 365),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Sources and event types present, with counts, for filter menus."""

    base = db.query(Event).filter(Event.tenant_id == current_user.organization_id)

    if hours:
        base = base.filter(
            Event.timestamp >= datetime.now(timezone.utc) - timedelta(hours=hours)
        )

    def counts(column):
        rows = (
            base.with_entities(column, func.count(Event.id))
            .group_by(column)
            .order_by(func.count(Event.id).desc())
            .limit(100)
            .all()
        )
        return [{"value": value, "count": count} for value, count in rows if value]

    return {
        "sources": counts(Event.source),
        "event_types": counts(Event.event_type),
    }


@router.get("/{event_id}", response_model=EventResponse)
def get_event(
    event_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    event = (
        db.query(Event)
        .filter(
            Event.id == event_id,
            Event.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if event is None:
        raise HTTPException(status_code=404, detail="Event not found")

    return event
