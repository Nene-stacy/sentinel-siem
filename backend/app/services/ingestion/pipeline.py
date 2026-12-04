"""
SEER shared ingestion pipeline.

    raw records -> adapter.parse -> replay check -> Event rows
                -> signals grouped into alerts -> (background)
                   detection rules + automated response

Every source uses this path. Tenant ownership always comes from the
authenticated credential, never from the payload.
"""

import hashlib
import json
import logging
from dataclasses import dataclass, field, fields as dataclass_fields
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import String
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.event import Event
from app.services.ingestion.base import NormalizedEvent, adapter_registry

# Importing the adapters registers them.
from app.services.ingestion.adapters import (  # noqa: F401
    agent_telemetry,
    email,
    firewall,
    generic,
    linux,
    web,
    windows,
)

logger = logging.getLogger(__name__)

MAX_RECORDS_PER_REQUEST = 1000
MAX_RECORD_BYTES = 64 * 1024
MAX_CLOCK_SKEW = timedelta(days=1)
FINGERPRINT_CHUNK = 500

ACTIVE_ALERT_STATUSES = ("OPEN", "ACKNOWLEDGED")

_EVENT_FIELDS = {
    item.name
    for item in dataclass_fields(NormalizedEvent)
} - {"metadata", "external_id", "signal", "timestamp", "source"}

# Column lengths, so oversized values are truncated instead of
# failing the whole batch on PostgreSQL.
_STRING_LIMITS = {
    column.name: column.type.length
    for column in Event.__table__.columns
    if isinstance(column.type, String) and column.type.length
}


class UnknownSourceType(ValueError):
    pass


@dataclass
class IngestResult:
    source_type: str
    received: int = 0
    stored: int = 0
    duplicates: int = 0
    ignored: int = 0
    rejected: int = 0
    signals: int = 0
    alerts_created: list[int] = field(default_factory=list)
    alerts_grouped: int = 0
    errors: list[str] = field(default_factory=list)
    # Human-readable description of the last stored event.
    last_summary: str | None = None


def _fingerprint(
    tenant_id: int,
    source_type: str,
    normalized: NormalizedEvent,
    record: Any,
) -> str:
    if normalized.external_id:
        basis = f"id:{normalized.external_id}"
    elif isinstance(record, (dict, list)):
        basis = json.dumps(record, sort_keys=True, default=str)
    else:
        basis = str(record).strip()

    return hashlib.sha256(
        f"{tenant_id}|{source_type}|{basis}".encode("utf-8")
    ).hexdigest()


def _clip(name: str, value: Any) -> Any:
    limit = _STRING_LIMITS.get(name)

    if limit and isinstance(value, str) and len(value) > limit:
        return value[:limit]

    return value


def _record_size(record: Any) -> int:
    if isinstance(record, str):
        return len(record.encode("utf-8", errors="ignore"))

    return len(json.dumps(record, default=str))


def _build_event(
    tenant_id: int,
    source_type: str,
    normalized: NormalizedEvent,
    record: Any,
    fingerprint: str,
    credential_id: int | None,
    now: datetime,
    data_source_id: int | None = None,
    defaults: dict[str, Any] | None = None,
) -> Event:
    timestamp = normalized.timestamp or now
    metadata = dict(normalized.metadata)

    # Do not let a wrong device clock push events past detection windows.
    if timestamp > now + MAX_CLOCK_SKEW:
        metadata["reported_timestamp"] = timestamp.isoformat()
        timestamp = now

    metadata["ingest"] = {
        "source_type": source_type,
        "credential_id": credential_id,
        "received_at": now.isoformat(),
    }

    if normalized.signal is not None:
        metadata["signal_rule"] = normalized.signal.rule

    values = {
        name: _clip(name, getattr(normalized, name))
        for name in _EVENT_FIELDS
    }

    # Fill gaps from what SEER knows about the device (e.g. web access
    # logs do not name the server that wrote them).
    for name, value in (defaults or {}).items():
        if name in values and values[name] is None and value:
            values[name] = _clip(name, value)

    if normalized.signal and not values.get("mitre_techniques"):
        values["mitre_techniques"] = normalized.signal.mitre_techniques or None

    return Event(
        tenant_id=tenant_id,
        timestamp=timestamp,
        source=_clip("source", normalized.source or source_type),
        raw_data=record if isinstance(record, dict) else {"line": str(record)},
        event_metadata={k: v for k, v in metadata.items() if v is not None},
        ingest_fingerprint=fingerprint,
        data_source_id=data_source_id,
        **values,
    )


def _existing_fingerprints(
    db: Session,
    tenant_id: int,
    fingerprints: list[str],
) -> set[str]:
    found: set[str] = set()

    for start in range(0, len(fingerprints), FINGERPRINT_CHUNK):
        chunk = fingerprints[start:start + FINGERPRINT_CHUNK]
        rows = (
            db.query(Event.ingest_fingerprint)
            .filter(
                Event.tenant_id == tenant_id,
                Event.ingest_fingerprint.in_(chunk),
            )
            .all()
        )
        found.update(row[0] for row in rows)

    return found


def signal_correlation_key(event: Event, rule: str) -> str:
    """One open alert per rule and attacking (or affected) entity."""

    entity = (
        event.source_ip
        or event.hostname
        or event.username
        or "global"
    )

    return f"signal:{rule}:{entity}"[:200]


def _raise_signal(
    db: Session,
    event: Event,
    normalized: NormalizedEvent,
    source_type: str,
    result: IngestResult,
) -> None:
    signal = normalized.signal
    correlation_key = signal_correlation_key(event, signal.rule)

    # Repeats of an active finding update the existing alert instead
    # of creating another one, so one attack stays one alert.
    existing = (
        db.query(Alert)
        .filter(
            Alert.tenant_id == event.tenant_id,
            Alert.deduplication_key.like(f"{correlation_key}:%"),
            Alert.status.in_(ACTIVE_ALERT_STATUSES),
        )
        .order_by(Alert.id.desc())
        .first()
    )

    if existing is not None:
        existing.event_id = event.id

        if signal.severity > existing.severity:
            existing.severity = signal.severity

        result.alerts_grouped += 1
        return

    alert = Alert(
        tenant_id=event.tenant_id,
        event_id=event.id,
        alert_type="SOURCE",
        source=source_type[:50],
        source_alert_id=None,
        deduplication_key=f"{correlation_key}:event-{event.id}",
        rule_name=f"{source_type}:{signal.rule}"[:150],
        title=signal.title[:255],
        description=(
            f"{signal.title}\n"
            f"Source: {source_type} | Rule: {signal.rule}\n"
            f"MITRE ATT&CK: {', '.join(signal.mitre_techniques) or 'n/a'}\n"
            f"Evidence: {(event.message or '')[:3000]}"
        ),
        severity=signal.severity,
        status="OPEN",
        detected_at=event.timestamp,
    )

    with db.begin_nested():
        db.add(alert)
        db.flush()

    result.alerts_created.append(alert.id)


# Shippers wrap each log line: Fluent Bit uses "log", Vector and
# rsyslog's omhttp JSON templates usually use "message" or "line".
_LINE_WRAPPER_KEYS = ("log", "line", "message", "msg")


def _unwrap_line(adapter, record: Any) -> Any:
    if adapter.input_format != "text" or not isinstance(record, dict):
        return record

    for key in _LINE_WRAPPER_KEYS:
        value = record.get(key)

        # Only unwrap shipper envelopes, not structured records that
        # happen to have a message field (e.g. JSON firewall logs).
        if isinstance(value, str) and len(record) <= 4:
            return value

    return record


def ingest_records(
    db: Session,
    tenant_id: int,
    source_type: str,
    records: list[Any],
    credential_id: int | None = None,
    now: datetime | None = None,
    data_source_id: int | None = None,
    defaults: dict[str, Any] | None = None,
) -> IngestResult:
    adapter = adapter_registry.get(source_type)

    if adapter is None:
        raise UnknownSourceType(source_type)

    now = now or datetime.now(timezone.utc)
    result = IngestResult(source_type=source_type, received=len(records))

    if len(records) > MAX_RECORDS_PER_REQUEST:
        raise ValueError(
            f"At most {MAX_RECORDS_PER_REQUEST} records may be sent per request."
        )

    # 1. Parse. A bad record must never drop the rest of the batch.
    parsed: list[tuple[Any, NormalizedEvent, str]] = []
    seen: set[str] = set()

    for index, record in enumerate(records):
        if _record_size(record) > MAX_RECORD_BYTES:
            result.rejected += 1
            result.errors.append(f"record {index}: larger than {MAX_RECORD_BYTES} bytes")
            continue

        try:
            normalized = adapter.parse(_unwrap_line(adapter, record))
        except Exception:
            logger.exception("Adapter %s failed on record %s", source_type, index)
            result.rejected += 1
            result.errors.append(f"record {index}: could not be parsed")
            continue

        if normalized is None:
            result.ignored += 1
            continue

        fingerprint = _fingerprint(tenant_id, source_type, normalized, record)

        if fingerprint in seen:
            result.duplicates += 1
            continue

        seen.add(fingerprint)
        parsed.append((record, normalized, fingerprint))

    # 2. Replay protection against what is already stored.
    existing = _existing_fingerprints(db, tenant_id, [item[2] for item in parsed])

    # 3. Store events and raise signals.
    for record, normalized, fingerprint in parsed:
        if fingerprint in existing:
            result.duplicates += 1
            continue

        event = _build_event(
            tenant_id, source_type, normalized, record,
            fingerprint, credential_id, now, data_source_id, defaults,
        )

        try:
            with db.begin_nested():
                db.add(event)
                db.flush()
        except IntegrityError:
            # A concurrent delivery stored it first.
            result.duplicates += 1
            continue

        result.stored += 1

        # Prefer a security-relevant event over plain syslog noise
        # ("Connection closed ...") as the device's latest-event summary.
        if event.event_type != "syslog" or result.last_summary is None:
            result.last_summary = " · ".join(
                part
                for part in (
                    event.event_type,
                    event.hostname,
                    event.source_ip,
                    event.username,
                )
                if part
            )

        if normalized.signal is not None:
            result.signals += 1
            _raise_signal(db, event, normalized, source_type, result)

    db.commit()

    # Keep the error list short in API responses.
    result.errors = result.errors[:20]

    return result
