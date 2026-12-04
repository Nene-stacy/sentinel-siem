"""Sign-in protection: lockout, no account discovery, self-monitoring."""

import os
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.core.security import hash_password
from app.core.tenant import get_db
from app.main import app
from app.models.audit_log import AuditLog
from app.models.event import Event
from app.models.login_attempt import LoginAttempt
from app.models.organization import Organization
from app.models.user import User
from app.services import login_protection as lp
from app.services.detection import detect_failed_logins

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture
def env():
    postgres_url = os.getenv("SEER_TEST_POSTGRES_URL")

    if postgres_url:
        engine = create_engine(postgres_url)
    else:
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    seed = Session()
    org = Organization(name="Acme", slug="acme")
    seed.add(org)
    seed.flush()
    seed.add(User(
        organization_id=org.id, email="Admin@Acme.test",
        password_hash=hash_password(PASSWORD), role="ORG_ADMIN", is_active=True,
    ))
    seed.commit()
    org_id = org.id
    seed.close()

    def override_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    yield TestClient(app), Session, org_id
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)


def login(client, email, password, ip):
    return client.post(
        "/api/v1/auth/login",
        data={"username": email, "password": password},
        headers={"X-Forwarded-For": ip},
    )


def test_normal_sign_in_still_works_including_mixed_case_email(env):
    client, _, _ = env
    assert login(client, "admin@acme.test", PASSWORD, "10.0.0.1").status_code == 200
    assert login(client, "ADMIN@ACME.TEST", PASSWORD, "10.0.0.1").status_code == 200


def test_five_failures_block_that_address_even_with_right_password(env):
    client, _, _ = env

    for _ in range(5):
        assert login(client, "admin@acme.test", "wrong", "203.0.113.9").status_code == 401

    blocked = login(client, "admin@acme.test", PASSWORD, "203.0.113.9")
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) > 0


def test_attacker_cannot_lock_the_real_admin_out(env):
    client, _, _ = env

    for _ in range(5):
        login(client, "admin@acme.test", "wrong", "203.0.113.9")

    # The administrator, from their own address, still gets in.
    assert login(client, "admin@acme.test", PASSWORD, "10.0.0.1").status_code == 200


def test_distributed_guessing_hits_the_account_wide_limit(env):
    client, _, _ = env

    for index in range(lp.ACCOUNT_LIMIT):
        login(client, "admin@acme.test", "wrong", f"198.51.100.{index + 1}")

    assert login(client, "admin@acme.test", PASSWORD, "10.0.0.1").status_code == 429


def test_password_spraying_blocks_the_address(env):
    client, _, _ = env

    for index in range(lp.ADDRESS_LIMIT):
        login(client, f"user{index}@acme.test", "wrong", "203.0.113.50")

    assert login(client, "admin@acme.test", PASSWORD, "203.0.113.50").status_code == 429


def test_unknown_and_real_accounts_behave_identically(env):
    client, _, _ = env
    outcomes = {}

    for email in ("admin@acme.test", "ghost@nowhere.test"):
        codes = [
            login(client, email, "wrong", "203.0.113.77").status_code
            for _ in range(7)
        ]
        outcomes[email] = codes

    assert outcomes["admin@acme.test"] == outcomes["ghost@nowhere.test"]
    assert outcomes["admin@acme.test"][:5] == [401] * 5
    assert outcomes["admin@acme.test"][5:] == [429, 429]


def test_blocked_requests_are_not_stored(env):
    client, Session, _ = env

    for _ in range(40):
        login(client, "admin@acme.test", "wrong", "203.0.113.9")

    db = Session()
    stored = db.query(LoginAttempt).count()
    db.close()
    assert stored == 5


def test_block_expires_after_the_window(env):
    client, Session, _ = env

    for _ in range(5):
        login(client, "admin@acme.test", "wrong", "203.0.113.9")

    db = Session()
    old = datetime.now(timezone.utc) - lp.WINDOW - timedelta(seconds=5)
    db.query(LoginAttempt).update({"created_at": old})
    db.commit()
    db.close()

    assert login(client, "admin@acme.test", PASSWORD, "203.0.113.9").status_code == 200


def test_success_clears_account_failures_but_not_address_failures(env):
    client, _, _ = env

    for _ in range(4):
        login(client, "admin@acme.test", "wrong", "10.0.0.1")

    assert login(client, "admin@acme.test", PASSWORD, "10.0.0.1").status_code == 200

    # Four more failures are fine: the earlier four were cleared.
    for _ in range(4):
        assert login(client, "admin@acme.test", "wrong", "10.0.0.1").status_code == 401


def test_failed_sign_ins_become_events_and_trigger_seers_own_detection(env):
    client, Session, org_id = env

    for _ in range(5):
        login(client, "admin@acme.test", "wrong", "203.0.113.9")

    db = Session()
    events = db.query(Event).filter(Event.source == "seer").all()
    assert len(events) == 5
    assert {e.event_type for e in events} == {"authentication_failure"}
    assert {e.source_ip for e in events} == {"203.0.113.9"}

    alerts = detect_failed_logins(db, tenant_id=org_id, threshold=5, window_minutes=15)
    assert alerts, "SEER's own brute-force detection should fire on attacks against SEER"

    entries = db.query(AuditLog).filter(AuditLog.action == "auth.sign_in_blocked").all()
    assert len(entries) == 1
    db.close()


def test_successful_sign_in_is_audited(env):
    client, Session, _ = env
    login(client, "admin@acme.test", PASSWORD, "10.0.0.1")

    db = Session()
    entry = db.query(AuditLog).filter(AuditLog.action == "auth.sign_in").one()
    assert entry.details["ip_address"] == "10.0.0.1"
    db.close()


def test_unknown_account_failures_create_no_events(env):
    client, Session, _ = env

    for _ in range(3):
        login(client, "ghost@nowhere.test", "wrong", "203.0.113.5")

    db = Session()
    assert db.query(Event).count() == 0
    db.close()


def test_unknown_email_still_costs_a_password_check(env, monkeypatch):
    """Unknown and real accounts must take the same work to refuse."""
    from app.api import auth as auth_module

    client, _, _ = env
    calls = []
    real = auth_module.verify_password

    def counting(plain, hashed):
        calls.append(hashed)
        return real(plain, hashed)

    monkeypatch.setattr(auth_module, "verify_password", counting)

    login(client, "ghost@nowhere.test", "wrong", "203.0.113.5")
    assert len(calls) == 1

    login(client, "admin@acme.test", "wrong", "203.0.113.6")
    assert len(calls) == 2
