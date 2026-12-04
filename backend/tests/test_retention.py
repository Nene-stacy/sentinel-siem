"""
Retention: keeping the database from filling the disk.

The behaviour that matters is what is *not* deleted. Evidence an alert
still points at has to survive, or SEER ends up showing alerts whose
supporting event has vanished.
"""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Importing the application registers every model, which the
# foreign keys between them need before the tables can be created.
from app.main import app  # noqa: F401
from app.core.database import Base
from app.models.agent_command import AgentCommand
from app.models.alert import Alert
from app.models.event import Event
from app.models.integration_credential import IntegrationCredential
from app.models.notification import NotificationDelivery
from app.models.organization import Organization
from app.models.user import User
from app.services import retention

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setenv("SEER_EVENT_RETENTION_DAYS", "90")
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    session.add(Organization(name="Org a", slug="org-a"))
    session.commit()
    yield session
    session.close()


def event(db, days_ago):
    row = Event(tenant_id=1, timestamp=NOW - timedelta(days=days_ago), source="agent",
                event_type="auth", severity=2)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_old_events_are_removed(db):
    event(db, 200)
    event(db, 120)
    event(db, 10)

    removed = retention.run_retention(db, now=NOW)

    assert removed["events"] == 2
    assert db.query(Event).count() == 1


def test_recent_events_are_kept(db):
    for days in (1, 30, 89):
        event(db, days)

    retention.run_retention(db, now=NOW)

    assert db.query(Event).count() == 3


def test_an_event_an_alert_still_points_at_is_never_removed(db):
    # Deleting it would leave an alert whose evidence has vanished.
    old = event(db, 300)
    db.add(
        Alert(tenant_id=1, event_id=old.id, alert_type="SENTINEL", source="sentinel",
              rule_name="r", title="Kept", description="d", severity=4, status="OPEN",
              detected_at=NOW - timedelta(days=300))
    )
    db.commit()

    removed = retention.run_retention(db, now=NOW)

    assert removed["events"] == 0
    assert db.query(Event).count() == 1


def test_retention_can_be_switched_off(db, monkeypatch):
    monkeypatch.setenv("SEER_EVENT_RETENTION_DAYS", "0")
    event(db, 900)

    removed = retention.run_retention(db, now=NOW)

    assert "events" not in removed
    assert db.query(Event).count() == 1


def test_a_nonsense_setting_falls_back_to_the_default(db, monkeypatch):
    monkeypatch.setenv("SEER_EVENT_RETENTION_DAYS", "ninety")
    event(db, 200)

    retention.run_retention(db, now=NOW)

    assert db.query(Event).count() == 0


def test_delivery_records_are_aged_out(db, monkeypatch):
    from app.models.notification import NotificationRecipient

    monkeypatch.setenv("SEER_DELIVERY_RETENTION_DAYS", "180")
    recipient = NotificationRecipient(tenant_id=1, name="Ops", email="a@b.test")
    db.add(recipient)
    db.commit()
    db.add(NotificationDelivery(tenant_id=1, recipient_id=recipient.id, channel="email",
                                kind="alert", status="SENT",
                                created_at=NOW - timedelta(days=400)))
    db.add(NotificationDelivery(tenant_id=1, recipient_id=recipient.id, channel="email",
                                kind="alert", status="SENT",
                                created_at=NOW - timedelta(days=10)))
    db.commit()

    removed = retention.run_retention(db, now=NOW)

    assert removed["notification_deliveries"] == 1
    assert db.query(NotificationDelivery).count() == 1


def test_estimate_reports_what_would_go_without_deleting_it(db):
    event(db, 200)
    event(db, 5)

    estimate = retention.estimate(db, now=NOW)

    assert estimate["events"] == 1
    assert estimate["events_total"] == 2
    assert db.query(Event).count() == 2


def test_deletion_happens_in_batches_so_one_statement_never_locks_everything(db, monkeypatch):
    monkeypatch.setattr(retention, "BATCH", 3)
    for _ in range(10):
        event(db, 200)

    removed = retention.run_retention(db, now=NOW)

    assert removed["events"] == 10
    assert db.query(Event).count() == 0
