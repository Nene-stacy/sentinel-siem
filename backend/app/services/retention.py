"""
Keeping the database from filling the disk.

Nothing in SEER deleted anything, which is fine for a week and fatal for a
year: a few hundred events a minute fills a small server's disk, Postgres
stops accepting writes, and SEER goes quiet at exactly the moment it is
most needed. An organization without a security team will not notice until
it has already stopped working.

What is kept and for how long reflects what each row is worth. Raw events
are the bulk of the data and the least individually valuable, so they go
first. Alerts, incidents and vulnerability findings are the record of what
happened and what was decided, so they are kept far longer, and an event
an alert still points at is never removed from under it.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.agent_command import AgentCommand
from app.models.alert import Alert
from app.models.event import Event
from app.models.notification import NotificationDelivery


logger = logging.getLogger(__name__)


def _days(name: str, default: int) -> int:
    """
    A retention setting in days. Zero means keep forever, which is a
    legitimate choice for somebody with a large disk and an auditor.
    """

    raw = os.getenv(name, str(default)).strip()

    try:
        value = int(raw)
    except ValueError:
        logger.warning("%s is not a number (%r); using %d days", name, raw, default)
        return default

    return max(0, value)


# Deleting in batches keeps each statement short. A single DELETE over
# millions of rows takes a long lock and can time out, leaving nothing
# deleted and the problem unsolved.
BATCH = 5000

# Several batches per run, so a backlog clears over a few nights rather
# than one run holding the database for an hour.
MAX_BATCHES = 40


def _delete_events(db: Session, cutoff: datetime) -> int:
    removed = 0

    for _ in range(MAX_BATCHES):
        # An event an alert still refers to is the evidence for that
        # alert. It stays as long as the alert does.
        ids = [
            row[0]
            for row in db.execute(
                select(Event.id)
                .where(
                    Event.timestamp < cutoff,
                    ~Event.id.in_(select(Alert.event_id).where(Alert.event_id.isnot(None))),
                )
                .limit(BATCH)
            ).all()
        ]

        if not ids:
            break

        db.query(Event).filter(Event.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
        removed += len(ids)

    # Shared rate-limit counters, which only exist when SEER runs more
    # than one API process.
    from app.services.rate_limiting import purge_old_buckets

    purged = purge_old_buckets(db, window=60)

    if purged:
        removed["rate_limit_buckets"] = purged

    return removed


def _delete_simple(db: Session, model, column, cutoff: datetime) -> int:
    removed = 0

    for _ in range(MAX_BATCHES):
        ids = [
            row[0]
            for row in db.execute(
                select(model.id).where(column < cutoff).limit(BATCH)
            ).all()
        ]

        if not ids:
            break

        db.query(model).filter(model.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
        removed += len(ids)

    return removed


def run_retention(db: Session, now: datetime | None = None) -> dict[str, int]:
    """
    Remove what is older than the configured limits.

    Returns what was removed so the scheduled job can log it and an
    administrator can see the policy working.
    """

    now = now or datetime.now(timezone.utc)
    removed: dict[str, int] = {}

    event_days = _days("SEER_EVENT_RETENTION_DAYS", 90)

    if event_days:
        removed["events"] = _delete_events(db, now - timedelta(days=event_days))

    # Delivery records are an audit trail of messages sent, useful for a
    # few months and not beyond.
    delivery_days = _days("SEER_DELIVERY_RETENTION_DAYS", 180)

    if delivery_days:
        removed["notification_deliveries"] = _delete_simple(
            db, NotificationDelivery, NotificationDelivery.created_at,
            now - timedelta(days=delivery_days),
        )

    # Commands that have finished. The response action they belong to is
    # the lasting record and is not touched here.
    command_days = _days("SEER_COMMAND_RETENTION_DAYS", 90)

    if command_days:
        removed["agent_commands"] = _delete_simple(
            db, AgentCommand, AgentCommand.created_at,
            now - timedelta(days=command_days),
        )

    return removed


def estimate(db: Session, now: datetime | None = None) -> dict[str, int]:
    """
    How much the next run would remove, without removing it.

    Lets an administrator see the effect of a retention setting before
    trusting it with data they cannot get back.
    """

    now = now or datetime.now(timezone.utc)
    event_days = _days("SEER_EVENT_RETENTION_DAYS", 90)

    if not event_days:
        return {"events": 0, "events_total": db.query(func.count(Event.id)).scalar() or 0}

    cutoff = now - timedelta(days=event_days)

    return {
        "events": db.query(func.count(Event.id))
        .filter(
            Event.timestamp < cutoff,
            ~Event.id.in_(select(Alert.event_id).where(Alert.event_id.isnot(None))),
        )
        .scalar()
        or 0,
        "events_total": db.query(func.count(Event.id)).scalar() or 0,
        "retention_days": event_days,
    }
