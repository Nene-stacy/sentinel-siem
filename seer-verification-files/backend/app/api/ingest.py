"""
Universal ingestion endpoint.

    POST /api/v1/ingest/{source_type}
    X-SEER-API-Key: <key created with provider "seer">

Body, any of:
  - JSON array of records
  - JSON object {"events": [...]} or {"lines": [...]}
  - a single JSON record
  - text/plain, one log line per line (text sources such as
    linux_syslog, firewall and web_access)
"""

import json
import threading
import time
from collections import defaultdict, deque

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Header,
    HTTPException,
    Request,
    status,
)
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.permissions import ANALYST, ORG_ADMIN, VIEWER, require_roles
from app.core.tenant import get_db
from app.models.event import Event
from app.models.user import User
from app.services.ingestion.base import adapter_registry
from app.services.ingestion.pipeline import (
    MAX_RECORDS_PER_REQUEST,
    UnknownSourceType,
    ingest_records,
)
from app.services.ingestion.post_ingest import run_post_ingest
from app.services.data_sources import (
    get_source_for_credential,
    record_connection_test,
    record_delivery,
)
from app.services.integration_credentials import verify_integration_credential


router = APIRouter(prefix="/api/v1/ingest", tags=["Ingestion"])

MAX_BODY_BYTES = 2 * 1024 * 1024
RATE_LIMIT_REQUESTS = 300
RATE_LIMIT_WINDOW_SECONDS = 60


class _RateLimiter:
    """
    Per-credential sliding window, per API process.

    Enough to stop one misbehaving forwarder from flooding SEER.
    Move this to Redis or Caddy when running several API workers.
    """

    def __init__(self, limit: int, window: int):
        self.limit = limit
        self.window = window
        self._hits: dict[int, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: int) -> bool:
        now = time.monotonic()

        with self._lock:
            hits = self._hits[key]

            while hits and now - hits[0] > self.window:
                hits.popleft()

            if len(hits) >= self.limit:
                return False

            hits.append(now)
            return True


rate_limiter = _RateLimiter(RATE_LIMIT_REQUESTS, RATE_LIMIT_WINDOW_SECONDS)


def _parse_body(body: bytes, content_type: str, input_format: str) -> list:
    if not body.strip():
        return []

    looks_like_json = body.lstrip()[:1] in (b"[", b"{")
    wants_json = "json" in content_type or (
        looks_like_json and "text/plain" not in content_type
    )

    data = None

    if wants_json:
        try:
            data = json.loads(body)
        except ValueError:
            # "[UFW BLOCK] ..." looks like JSON but is a log line.
            if "json" in content_type or input_format != "text":
                raise HTTPException(400, "The request body is not valid JSON.")

    if data is not None:

        if isinstance(data, list):
            return data

        if isinstance(data, dict):
            for key in ("events", "lines", "records"):
                if isinstance(data.get(key), list):
                    return data[key]

            return [data]

        raise HTTPException(400, "Send a JSON array or object.")

    if input_format != "text":
        raise HTTPException(
            415,
            "This source expects JSON records.",
        )

    text = body.decode("utf-8", errors="replace")
    return [line for line in text.splitlines() if line.strip()]


@router.get("/sources")
def list_sources(
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """Source types SEER can ingest, and whether they take JSON or text."""

    return adapter_registry.describe()


def client_ip(request: Request) -> str | None:
    """
    The device's address, for display only. Behind Caddy the real
    client is the first X-Forwarded-For entry; never used for security.
    """

    forwarded = request.headers.get("x-forwarded-for", "")

    if forwarded:
        return forwarded.split(",")[0].strip()[:45] or None

    return request.client.host if request.client else None


@router.post("/test")
async def connection_test(
    request: Request,
    x_seer_api_key: str | None = Header(default=None, alias="X-SEER-API-Key"),
    db: Session = Depends(get_db),
):
    """
    Run from a device to prove it can reach SEER and that its key works.
    Stores nothing except the time and address of the test.
    """

    if not x_seer_api_key:
        raise HTTPException(401, "Missing integration API key")

    credential = None

    for provider in ("seer", "wazuh"):
        credential = await run_in_threadpool(
            verify_integration_credential, db, x_seer_api_key, provider
        )
        if credential is not None:
            break

    if credential is None:
        raise HTTPException(401, "Invalid or inactive integration API key")

    if not rate_limiter.allow(credential.id):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Rate limit exceeded.")

    source = await run_in_threadpool(
        record_connection_test, db, credential.id, client_ip(request)
    )

    if source is None:
        return {
            "ok": True,
            "message": "SEER reached. This key is not linked to a registered device.",
        }

    return {
        "ok": True,
        "message": f"SEER reached. '{source.name}' is authenticated.",
        "device": source.name,
        "send_logs_to": (
            "/api/v1/integrations/wazuh/alerts"
            if source.source_type == "wazuh"
            else f"/api/v1/ingest/{source.source_type}"
        ),
    }


@router.get("/status")
def ingestion_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """
    Which sources are sending data to this organization.

    Grouped by the event's source (linux, windows, sysmon, firewall,
    web, email, wazuh, ...), with the last 24 hours of volume.
    """

    since = datetime.now(timezone.utc) - timedelta(hours=24)
    tenant_id = current_user.organization_id

    totals = (
        db.query(
            Event.source,
            func.count(Event.id),
            func.max(Event.timestamp),
        )
        .filter(Event.tenant_id == tenant_id)
        .group_by(Event.source)
        .all()
    )

    recent = dict(
        db.query(Event.source, func.count(Event.id))
        .filter(Event.tenant_id == tenant_id, Event.timestamp >= since)
        .group_by(Event.source)
        .all()
    )

    return [
        {
            "source": source,
            "total_events": total,
            "events_24h": recent.get(source, 0),
            "last_event_at": last_seen,
        }
        for source, total, last_seen in sorted(
            totals,
            key=lambda row: row[2].timestamp() if row[2] else 0,
            reverse=True,
        )
    ]


@router.post("/{source_type}")
async def ingest(
    source_type: str,
    request: Request,
    background_tasks: BackgroundTasks,
    x_seer_api_key: str | None = Header(default=None, alias="X-SEER-API-Key"),
    db: Session = Depends(get_db),
):
    adapter = adapter_registry.get(source_type)

    if adapter is None:
        raise HTTPException(404, f"Unknown source type {source_type!r}.")

    if not x_seer_api_key:
        raise HTTPException(
            401,
            "Missing integration API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    # Database work is synchronous; keep it off the event loop.
    credential = await run_in_threadpool(
        verify_integration_credential, db, x_seer_api_key, "seer"
    )

    if credential is None:
        raise HTTPException(
            401,
            "Invalid or inactive integration API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    # A device's key only works for its own log type, so a leaked
    # Linux key cannot be used to inject firewall or email events.
    registered = await run_in_threadpool(
        get_source_for_credential, db, credential.id
    )

    if registered is not None and registered.source_type != source_type:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"This key belongs to '{registered.name}' and can only send "
            f"to /api/v1/ingest/{registered.source_type}.",
        )

    if not rate_limiter.allow(credential.id):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Rate limit exceeded for this integration key.",
            headers={"Retry-After": str(RATE_LIMIT_WINDOW_SECONDS)},
        )

    declared = request.headers.get("content-length")

    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise HTTPException(413, f"Request body larger than {MAX_BODY_BYTES} bytes.")

    body = b""

    async for chunk in request.stream():
        body += chunk

        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(413, f"Request body larger than {MAX_BODY_BYTES} bytes.")

    records = _parse_body(
        body,
        request.headers.get("content-type", "").lower(),
        adapter.input_format,
    )

    if len(records) > MAX_RECORDS_PER_REQUEST:
        raise HTTPException(
            413,
            f"At most {MAX_RECORDS_PER_REQUEST} records may be sent per request.",
        )

    try:
        result = await run_in_threadpool(
            ingest_records,
            db=db,
            tenant_id=credential.organization_id,
            source_type=source_type,
            records=records,
            credential_id=credential.id,
            data_source_id=registered.id if registered is not None else None,
        )
    except UnknownSourceType:
        raise HTTPException(404, f"Unknown source type {source_type!r}.")

    if result.stored:
        await run_in_threadpool(
            record_delivery,
            db,
            credential.id,
            result.stored,
            result.last_summary,
            client_ip(request),
        )

        background_tasks.add_task(
            run_post_ingest,
            credential.organization_id,
            list(result.alerts_created),
        )

    return {
        "source_type": result.source_type,
        "received": result.received,
        "stored": result.stored,
        "duplicates": result.duplicates,
        "ignored": result.ignored,
        "rejected": result.rejected,
        "signals": result.signals,
        "alerts_created": result.alerts_created,
        "alerts_grouped": result.alerts_grouped,
        "errors": result.errors,
    }
