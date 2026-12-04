"""
Removing things that were added.

A device that has been decommissioned, or a rule created by mistake,
should be removable. What must survive is the history: the events a
machine sent are the record of what happened on the network, and they
are not the machine's to take with it.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.core.database import Base
from app.core.security import hash_password
from app.core.tenant import get_db
from app.models.audit_log import AuditLog
from app.models.data_source import DataSource
from app.models.detection_rule import DetectionRule
from app.models.event import Event
from app.models.integration_credential import IntegrationCredential
from app.models.organization import Organization
from app.models.user import User
from app.models.vulnerability import VulnerabilityFinding, VulnerabilityTarget

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture
def env():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    seed = Session()
    for tag in ("a", "b"):
        org = Organization(name=f"Org {tag}", slug=f"org-{tag}")
        seed.add(org)
        seed.flush()
        for role in ("ORG_ADMIN", "ANALYST"):
            seed.add(User(organization_id=org.id, email=f"{role.lower()}@{tag}.test",
                          password_hash=hash_password(PASSWORD), role=role, is_active=True))
    seed.commit()
    seed.close()

    def override_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)

    def login(email):
        token = client.post("/api/v1/auth/login",
                            data={"username": email, "password": PASSWORD}).json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    yield client, login, Session
    app.dependency_overrides.clear()


def make_device(Session, tenant=1, credential_id=1, name="RECEPTION-PC"):
    db = Session()
    credential = IntegrationCredential(
        id=credential_id, organization_id=tenant, name=f"key-{credential_id}",
        provider="seer", key_hash="x" * 64, key_prefix=f"sk{credential_id}",
        is_active=True,
    )
    db.add(credential)
    db.flush()
    source = DataSource(organization_id=tenant, name=name, product="seer-agent",
                        source_type="endpoint", credential_id=credential.id,
                        hostname=name)
    db.add(source)
    db.commit()
    source_id = source.id
    db.close()
    return source_id


def test_a_device_can_be_deleted(env):
    client, login, Session = env
    source_id = make_device(Session)

    response = client.delete(f"/api/v1/data-sources/{source_id}",
                             headers=login("org_admin@a.test"))

    assert response.status_code == 204
    db = Session()
    assert db.query(DataSource).filter(DataSource.id == source_id).first() is None


def test_deleting_a_device_keeps_the_events_it_sent(env):
    # The history of what happened on the network is not the machine's to
    # take with it.
    client, login, Session = env
    source_id = make_device(Session)

    db = Session()
    db.add(Event(tenant_id=1, timestamp=__import__("datetime").datetime.now(
        __import__("datetime").timezone.utc), source="agent", event_type="auth",
        severity=3, hostname="RECEPTION-PC", data_source_id=source_id))
    db.commit()
    db.close()

    client.delete(f"/api/v1/data-sources/{source_id}", headers=login("org_admin@a.test"))

    db = Session()
    events = db.query(Event).all()
    assert len(events) == 1
    assert events[0].hostname == "RECEPTION-PC"
    assert events[0].data_source_id is None


def test_deleting_a_device_removes_its_vulnerability_assessment(env):
    client, login, Session = env
    source_id = make_device(Session)

    db = Session()
    target = VulnerabilityTarget(tenant_id=1, kind="device", name="RECEPTION-PC",
                                 data_source_id=source_id)
    db.add(target)
    db.flush()
    db.add(VulnerabilityFinding(tenant_id=1, target_id=target.id, finding_key="k",
                                check="c", title="t", severity=3, impact="i",
                                remediation="r"))
    db.commit()
    db.close()

    client.delete(f"/api/v1/data-sources/{source_id}", headers=login("org_admin@a.test"))

    db = Session()
    assert db.query(VulnerabilityTarget).count() == 0
    assert db.query(VulnerabilityFinding).count() == 0


def test_deleting_a_device_is_recorded_in_the_audit_log(env):
    client, login, Session = env
    source_id = make_device(Session)

    client.delete(f"/api/v1/data-sources/{source_id}", headers=login("org_admin@a.test"))

    db = Session()
    entry = db.query(AuditLog).filter(AuditLog.action == "DATA_SOURCE_DELETED").first()
    assert entry is not None
    assert entry.target_id == str(source_id)


def test_an_analyst_may_not_delete_a_device(env):
    client, login, Session = env
    source_id = make_device(Session)

    response = client.delete(f"/api/v1/data-sources/{source_id}",
                             headers=login("analyst@a.test"))

    assert response.status_code == 403


def test_a_device_belonging_to_another_organization_cannot_be_deleted(env):
    client, login, Session = env
    source_id = make_device(Session, tenant=2, credential_id=2)

    response = client.delete(f"/api/v1/data-sources/{source_id}",
                             headers=login("org_admin@a.test"))

    assert response.status_code == 404


def test_a_detection_rule_can_be_deleted(env):
    client, login, Session = env
    db = Session()
    rule = DetectionRule(organization_id=1, name="Noisy rule",
                         rule_type="failed_logins", threshold=5,
                         window_minutes=10, severity=3, is_enabled=True)
    db.add(rule)
    db.commit()
    rule_id = rule.id
    db.close()

    response = client.delete(f"/api/v1/detection-rules/{rule_id}",
                             headers=login("org_admin@a.test"))

    assert response.status_code == 204
    db = Session()
    assert db.query(DetectionRule).count() == 0


def test_another_organizations_rule_cannot_be_deleted(env):
    client, login, Session = env
    db = Session()
    rule = DetectionRule(organization_id=2, name="Theirs",
                         rule_type="failed_logins", threshold=5,
                         window_minutes=10, severity=3, is_enabled=True)
    db.add(rule)
    db.commit()
    rule_id = rule.id
    db.close()

    response = client.delete(f"/api/v1/detection-rules/{rule_id}",
                             headers=login("org_admin@a.test"))

    assert response.status_code == 404


# --- the audit trail is readable ----------------------------------------


def test_an_admin_can_read_the_audit_trail(env):
    client, login, Session = env
    source_id = make_device(Session)
    client.delete(f"/api/v1/data-sources/{source_id}", headers=login("org_admin@a.test"))

    entries = client.get("/api/v1/audit", headers=login("org_admin@a.test")).json()

    assert any(e["action"] == "DATA_SOURCE_DELETED" for e in entries)
    assert entries[0]["actor"] == "org_admin@a.test"


def test_an_analyst_cannot_read_the_audit_trail(env):
    # It names people, so it is an administrator's view.
    client, login, _ = env

    assert client.get("/api/v1/audit", headers=login("analyst@a.test")).status_code == 403


def test_the_audit_trail_does_not_cross_organizations(env):
    client, login, Session = env
    source_id = make_device(Session)
    client.delete(f"/api/v1/data-sources/{source_id}", headers=login("org_admin@a.test"))

    # Org B sees its own activity (its sign-in) but never org A's.
    entries = client.get("/api/v1/audit", headers=login("org_admin@b.test")).json()

    assert not any(e["action"] == "DATA_SOURCE_DELETED" for e in entries)


def test_automatic_activity_is_labelled_rather_than_left_blank(env):
    client, login, Session = env
    db = Session()
    db.add(AuditLog(tenant_id=1, actor_user_id=None, action="RETENTION_RUN",
                    target_type="system", target_id=None))
    db.commit()
    db.close()

    entries = client.get("/api/v1/audit", headers=login("org_admin@a.test")).json()

    # Found by action rather than by position: signing in to read the log
    # writes its own entry, and two rows created in the same second have
    # no guaranteed order between them.
    automatic = [e for e in entries if e["action"] == "RETENTION_RUN"]

    assert automatic and automatic[0]["actor"] == "SEER (automatic)"
