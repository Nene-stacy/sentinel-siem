"""
Security review tests: tenant isolation and role enforcement.

These use REAL login tokens (no auth overrides). Two companies are
created. Company B's administrator then tries to read, change or
trigger everything that belongs to company A. Every attempt must be
refused (403/404), and list endpoints must never reveal A's data.
"""

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base
from app.core.security import hash_password
from app.core.tenant import get_db
from app.main import app
from app.models.organization import Organization
from app.models.user import User

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture
def world():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    db = Session()

    def override_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db

    people = {}

    for tag in ("a", "b"):
        org = Organization(name=f"Company {tag}", slug=f"company-{tag}")
        db.add(org)
        db.flush()

        for role in ("ORG_ADMIN", "ANALYST", "VIEWER"):
            user = User(
                organization_id=org.id,
                email=f"{role.lower()}@{tag}.test",
                password_hash=hash_password(PASSWORD),
                role=role,
                is_active=True,
            )
            db.add(user)
            db.flush()
            people[(tag, role)] = user.id

    db.commit()
    db.close()

    client = TestClient(app)
    tokens = {}

    for (tag, role) in people:
        response = client.post(
            "/api/v1/auth/login",
            data={"username": f"{role.lower()}@{tag}.test", "password": PASSWORD},
        )
        assert response.status_code == 200, response.text
        tokens[(tag, role)] = response.json()["access_token"]

    def as_user(tag, role="ORG_ADMIN"):
        return {"Authorization": f"Bearer {tokens[(tag, role)]}"}

    yield client, as_user, people

    app.dependency_overrides.clear()


def seed_company_a(client, as_user):
    """Create one of everything in company A and return the ids."""
    h = as_user("a")
    ids = {}

    ids["event"] = client.post("/api/v1/events/", headers=h, json={
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "linux", "event_type": "ssh_failed",
        "severity": 3, "message": "A-ONLY-SECRET-MESSAGE",
        "source_ip": "198.51.100.7",
    }).json()["event_id"]

    alert = client.post("/api/v1/alerts/", headers=h, json={
        "source": "linux", "rule_name": "repeated_failed_logins",
        "title": "A-ONLY-ALERT", "description": "d", "severity": 4,
    })
    assert alert.status_code in (200, 201), alert.text
    ids["alert"] = alert.json()["id"]

    incident = client.post("/api/v1/incidents", headers=h, json={
        "title": "A-ONLY-INCIDENT", "alert_ids": [ids["alert"]],
    })
    assert incident.status_code in (200, 201), incident.text
    ids["incident"] = incident.json()["id"]

    source = client.post("/api/v1/data-sources/", headers=h, json={
        "product": "linux_server", "name": "A-ONLY-SERVER",
    })
    assert source.status_code in (200, 201), source.text
    ids["source"] = source.json()["id"]

    policy = client.post("/api/v1/response-policies/", headers=h, json={
        "action_name": "block_ip", "rule_name": "repeated_failed_logins",
    })
    assert policy.status_code in (200, 201), policy.text
    ids["policy"] = policy.json()["id"]

    rule = client.post("/api/v1/detection-rules", headers=h, json={
        "name": "A rule", "rule_type": "repeated_failed_logins",
    })
    assert rule.status_code in (200, 201), rule.text
    ids["rule"] = rule.json()["id"]

    cred = client.post("/api/v1/integrations/credentials", headers=h, json={
        "name": "A credential",
    })
    assert cred.status_code in (200, 201), cred.text
    ids["credential"] = cred.json()["id"]

    return ids


def test_company_b_cannot_touch_company_a_by_id(world):
    client, as_user, people = world
    ids = seed_company_a(client, as_user)
    b = as_user("b")

    attempts = [
        ("GET", f"/api/v1/events/{ids['event']}", None),
        ("GET", f"/api/v1/alerts/{ids['alert']}", None),
        ("GET", f"/api/v1/alerts/{ids['alert']}/notes", None),
        ("POST", f"/api/v1/alerts/{ids['alert']}/notes", {"note": "x", "content": "x"}),
        ("PATCH", f"/api/v1/alerts/{ids['alert']}/status", {"status": "RESOLVED"}),
        ("POST", f"/api/v1/ai/alerts/{ids['alert']}/analyze", None),
        ("POST", f"/api/v1/investigations/alerts/{ids['alert']}", {}),
        ("GET", f"/api/v1/incidents/{ids['incident']}", None),
        ("GET", f"/api/v1/incidents/{ids['incident']}/timeline", None),
        ("PATCH", f"/api/v1/incidents/{ids['incident']}", {"title": "hijacked"}),
        ("POST", f"/api/v1/incidents/{ids['incident']}/status", {"status": "CLOSED"}),
        ("POST", f"/api/v1/incidents/{ids['incident']}/assign",
         {"assigned_to": people[("b", "ANALYST")]}),
        ("DELETE", f"/api/v1/incidents/{ids['incident']}/alerts/{ids['alert']}", None),
        ("GET", f"/api/v1/data-sources/{ids['source']}", None),
        ("GET", f"/api/v1/data-sources/{ids['source']}/events", None),
        ("POST", f"/api/v1/data-sources/{ids['source']}/rotate-key", None),
        ("POST", f"/api/v1/data-sources/{ids['source']}/revoke", None),
        ("PATCH", f"/api/v1/response-policies/{ids['policy']}", {"enabled": False}),
        ("DELETE", f"/api/v1/response-policies/{ids['policy']}", None),
        ("PATCH", f"/api/v1/detection-rules/{ids['rule']}", {"is_enabled": False}),
        ("POST", f"/api/v1/integrations/credentials/{ids['credential']}/revoke", None),
        ("PATCH", f"/api/v1/users/{people[('a', 'ANALYST')]}/deactivate", None),
        ("PATCH", f"/api/v1/users/{people[('a', 'ANALYST')]}/reactivate", None),
        ("PATCH", f"/api/v1/users/{people[('a', 'ANALYST')]}/role", {"role": "VIEWER"}),
    ]

    leaks = []

    for method, path, body in attempts:
        response = client.request(method, path, headers=b, json=body)

        if response.status_code < 400:
            leaks.append(f"{method} {path} -> {response.status_code}")

    assert not leaks, "Company B reached company A's data:\n" + "\n".join(leaks)


def test_company_b_cannot_link_or_act_on_company_a_objects(world):
    client, as_user, people = world
    ids = seed_company_a(client, as_user)
    b = as_user("b")

    # New incident in B that tries to pull in A's alert
    response = client.post("/api/v1/incidents", headers=b, json={
        "title": "B incident", "alert_ids": [ids["alert"]],
    })
    assert response.status_code >= 400, response.text

    # Response request against A's alert
    response = client.post("/api/v1/responses/", headers=b, json={
        "alert_id": ids["alert"], "action_name": "block_ip",
        "parameters": {"ip_address": "198.51.100.7"},
    })
    assert response.status_code >= 400, response.text

    # B's incident assigned to A's user
    own = client.post("/api/v1/incidents", headers=b, json={"title": "B own"})
    assert own.status_code in (200, 201), own.text
    response = client.post(
        f"/api/v1/incidents/{own.json()['id']}/assign",
        headers=b, json={"assigned_to": people[("a", "ANALYST")]},
    )
    assert response.status_code >= 400, response.text


def test_lists_never_contain_other_company_data(world):
    client, as_user, _ = world
    seed_company_a(client, as_user)
    b = as_user("b")

    for path in (
        "/api/v1/events/", "/api/v1/alerts/", "/api/v1/incidents",
        "/api/v1/data-sources/", "/api/v1/response-policies/",
        "/api/v1/detection-rules", "/api/v1/integrations/credentials",
        "/api/v1/responses/", "/api/v1/users/", "/api/v1/users/assignable",
        "/api/v1/ingest/sources", "/api/v1/ingest/status",
        "/api/v1/events/facets", "/api/v1/organization",
    ):
        response = client.get(path, headers=b)
        assert response.status_code == 200, f"{path}: {response.text}"
        text = response.text

        for marker in ("A-ONLY", "198.51.100.7", "@a.test", "Company a"):
            assert marker not in text, f"{path} leaked {marker!r}"


def test_viewer_cannot_change_anything(world):
    client, as_user, people = world
    ids = seed_company_a(client, as_user)
    v = as_user("a", "VIEWER")

    forbidden = [
        ("POST", "/api/v1/incidents", {"title": "x"}),
        ("PATCH", f"/api/v1/incidents/{ids['incident']}", {"title": "x"}),
        ("POST", f"/api/v1/incidents/{ids['incident']}/status", {"status": "CLOSED"}),
        ("PATCH", f"/api/v1/alerts/{ids['alert']}/status", {"status": "RESOLVED"}),
        ("POST", "/api/v1/response-policies/", {"action_name": "block_ip"}),
        ("PATCH", f"/api/v1/response-policies/{ids['policy']}", {"enabled": False}),
        ("DELETE", f"/api/v1/response-policies/{ids['policy']}", None),
        ("POST", "/api/v1/data-sources/", {"product": "linux_server", "name": "x"}),
        ("POST", f"/api/v1/data-sources/{ids['source']}/rotate-key", None),
        ("POST", f"/api/v1/data-sources/{ids['source']}/revoke", None),
        ("POST", "/api/v1/integrations/credentials", {"name": "x"}),
        ("POST", "/api/v1/users/", {"email": "n@a.test", "password": PASSWORD + "x", "role": "ORG_ADMIN"}),
        ("PATCH", f"/api/v1/users/{people[('a', 'ANALYST')]}/role", {"role": "ORG_ADMIN"}),
        ("POST", "/api/v1/responses/", {"alert_id": ids["alert"], "action_name": "block_ip"}),
        ("POST", "/api/v1/events/", {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "x", "event_type": "x", "severity": 1}),
    ]

    leaks = []

    for method, path, body in forbidden:
        response = client.request(method, path, headers=v, json=body)

        if response.status_code < 400:
            leaks.append(f"{method} {path} -> {response.status_code}")

    assert not leaks, "A viewer could change data:\n" + "\n".join(leaks)


def test_analyst_cannot_do_admin_only_things(world):
    client, as_user, people = world
    ids = seed_company_a(client, as_user)
    analyst = as_user("a", "ANALYST")

    forbidden = [
        ("POST", "/api/v1/users/", {"email": "n@a.test", "password": PASSWORD + "x", "role": "ORG_ADMIN"}),
        ("PATCH", f"/api/v1/users/{people[('a', 'VIEWER')]}/role", {"role": "ORG_ADMIN"}),
        ("PATCH", f"/api/v1/users/{people[('a', 'ORG_ADMIN')]}/deactivate", None),
        ("POST", "/api/v1/data-sources/", {"product": "linux_server", "name": "x"}),
        ("POST", f"/api/v1/data-sources/{ids['source']}/revoke", None),
        ("POST", "/api/v1/integrations/credentials", {"name": "x"}),
    ]

    leaks = []

    for method, path, body in forbidden:
        response = client.request(method, path, headers=analyst, json=body)

        if response.status_code < 400:
            leaks.append(f"{method} {path} -> {response.status_code}")

    assert not leaks, "An analyst did admin-only things:\n" + "\n".join(leaks)


def test_requests_without_valid_token_are_refused(world):
    client, as_user, _ = world

    for path in ("/api/v1/alerts/", "/api/v1/events/", "/api/v1/users/"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer nonsense"}).status_code == 401


def test_token_with_tampered_role_or_org_is_refused(world):
    import jwt as pyjwt
    client, as_user, people = world
    token = as_user("b", "VIEWER")["Authorization"].split()[1]
    claims = pyjwt.decode(token, options={"verify_signature": False})
    claims["role"] = "ORG_ADMIN"
    claims["organization_id"] = 1
    forged = pyjwt.encode(claims, "wrong-key", algorithm="HS256")
    assert client.get(
        "/api/v1/users/", headers={"Authorization": f"Bearer {forged}"}
    ).status_code == 401

    # "alg: none" tokens must be refused too
    none_token = pyjwt.encode(claims, None, algorithm="none")
    assert client.get(
        "/api/v1/users/", headers={"Authorization": f"Bearer {none_token}"}
    ).status_code == 401


def test_role_comes_from_database_not_from_token(world):
    """Demoting a user takes effect immediately, even with an old token."""
    client, as_user, people = world
    analyst_headers = as_user("a", "ANALYST")

    admin = as_user("a")
    response = client.patch(
        f"/api/v1/users/{people[('a', 'ANALYST')]}/role",
        headers=admin, json={"role": "VIEWER"},
    )
    assert response.status_code == 200, response.text

    blocked = client.post("/api/v1/incidents", headers=analyst_headers, json={"title": "x"})
    assert blocked.status_code == 403
