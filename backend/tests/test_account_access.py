"""Joining SEER and recovering an account: the rules that make it safe."""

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
from app.models.account_token import AccountToken
from app.models.organization import Organization
from app.models.user import User
from app.services import account_access

PASSWORD = "Correct-Horse-Battery-9"
NEW_PASSWORD = "Another-Long-Passphrase-42"


@pytest.fixture
def mail(monkeypatch):
    """Capture the invitation and reset emails instead of sending them."""

    outbox = []
    monkeypatch.setattr(
        account_access, "send_email",
        lambda to, subject, body: outbox.append((to, subject, body)) or None,
    )

    return outbox


@pytest.fixture
def env():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    seed = Session()

    for tag in ("a", "b"):
        org = Organization(name=f"Org {tag}", slug=f"org-{tag}")
        seed.add(org)
        seed.flush()

        for role in ("ORG_ADMIN", "ANALYST"):
            seed.add(
                User(
                    organization_id=org.id,
                    email=f"{role.lower()}@{tag}.test",
                    password_hash=hash_password(PASSWORD),
                    role=role,
                    is_active=True,
                )
            )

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

    def login(email, password=PASSWORD):
        return client.post(
            "/api/v1/auth/login",
            data={"username": email, "password": password},
        )

    def headers(email):
        return {"Authorization": f"Bearer {login(email).json()['access_token']}"}

    yield client, headers, login, Session
    app.dependency_overrides.clear()


def token_from(body: str) -> str:
    return body.split("token=")[1].split("\n")[0].strip()


# ---- inviting -------------------------------------------------------------

def test_an_admin_invites_someone_who_then_sets_their_own_password(env, mail):
    client, headers, login, Session = env

    invited = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test", "role": "ANALYST"},
    )
    assert invited.status_code == 201, invited.text
    assert invited.json()["email_sent"] is True

    to, subject, body = mail[0]
    assert to == "new@a.test"
    assert "SEER account" in subject

    # The account cannot be used until a password is set.
    assert login("new@a.test").status_code == 401

    accepted = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token_from(body), "password": NEW_PASSWORD},
    )
    assert accepted.status_code == 200, accepted.text

    assert login("new@a.test", NEW_PASSWORD).status_code == 200


def test_an_analyst_cannot_invite_anyone(env, mail):
    client, headers, _, _ = env

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("analyst@a.test"),
        json={"email": "new@a.test"},
    )
    assert response.status_code == 403


def test_inviting_an_active_account_is_refused(env, mail):
    """Otherwise an invite would be a way to take over somebody's account."""

    client, headers, _, _ = env

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "analyst@a.test"},
    )
    assert response.status_code == 409
    assert "reset their own password" in response.text


def test_someone_who_never_accepted_can_be_invited_again(env, mail):
    client, headers, _, _ = env
    body = {"email": "new@a.test", "role": "ANALYST"}

    client.post("/api/v1/users/invite", headers=headers("org_admin@a.test"), json=body)
    again = client.post(
        "/api/v1/users/invite", headers=headers("org_admin@a.test"), json=body
    )

    assert again.status_code == 201
    assert len(mail) == 2


def test_the_older_invitation_stops_working(env, mail):
    """Only the newest link is live, so a forwarded old email is useless."""

    client, headers, _, _ = env
    body = {"email": "new@a.test", "role": "ANALYST"}

    client.post("/api/v1/users/invite", headers=headers("org_admin@a.test"), json=body)
    client.post("/api/v1/users/invite", headers=headers("org_admin@a.test"), json=body)

    first = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )
    assert first.status_code == 400

    second = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token_from(mail[1][2]), "password": NEW_PASSWORD},
    )
    assert second.status_code == 200


def test_an_invitation_cannot_be_used_twice(env, mail):
    client, headers, _, _ = env

    client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )
    token = token_from(mail[0][2])

    assert client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token, "password": NEW_PASSWORD},
    ).status_code == 200

    assert client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token, "password": "Yet-Another-Passphrase-7"},
    ).status_code == 400


def test_an_email_address_from_another_organization_is_refused(env, mail):
    client, headers, _, Session = env
    session = Session()
    session.add(
        User(
            organization_id=2, email="pending@b.test",
            password_hash=hash_password(PASSWORD), role="ANALYST", is_active=False,
        )
    )
    session.commit()

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "pending@b.test"},
    )
    assert response.status_code == 409
    assert "another organization" in response.text


# ---- resetting ------------------------------------------------------------

def test_someone_can_reset_their_forgotten_password(env, mail):
    client, headers, login, _ = env

    assert client.post(
        "/api/v1/auth/forgot-password", json={"email": "analyst@a.test"}
    ).status_code == 204

    token = token_from(mail[0][2])

    reset = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "password": NEW_PASSWORD},
    )
    assert reset.status_code == 200

    assert login("analyst@a.test", NEW_PASSWORD).status_code == 200
    assert login("analyst@a.test", PASSWORD).status_code == 401


def test_asking_about_an_unknown_address_looks_identical(env, mail):
    """
    Otherwise the form becomes a way to discover who uses SEER.
    """

    client, _, _, _ = env

    known = client.post(
        "/api/v1/auth/forgot-password", json={"email": "analyst@a.test"}
    )
    unknown = client.post(
        "/api/v1/auth/forgot-password", json={"email": "nobody@nowhere.test"}
    )

    assert known.status_code == unknown.status_code == 204
    assert known.content == unknown.content
    assert len(mail) == 1, "only the real address receives anything"


def test_a_reset_link_expires(env, mail):
    client, _, _, Session = env
    session = Session()

    client.post("/api/v1/auth/forgot-password", json={"email": "analyst@a.test"})

    record = session.query(AccountToken).one()
    record.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    session.commit()

    response = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )
    assert response.status_code == 400


def test_an_invite_link_cannot_be_used_to_reset(env, mail):
    """The purposes are separate, so a long-lived invite cannot stand in
    for a short-lived reset."""

    client, headers, _, _ = env

    client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    response = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )
    assert response.status_code == 400


def test_a_made_up_token_is_refused(env, mail):
    client, _, _, _ = env

    response = client.post(
        "/api/v1/auth/reset-password",
        json={"token": "x" * 40, "password": NEW_PASSWORD},
    )
    assert response.status_code == 400


def test_repeated_requests_are_throttled(env, mail, monkeypatch):
    monkeypatch.setattr(account_access, "MAX_REQUESTS_PER_HOUR", 2)

    client, _, _, _ = env

    for _ in range(5):
        client.post("/api/v1/auth/forgot-password", json={"email": "analyst@a.test"})

    assert len(mail) == 2, "the form must not be usable to flood an inbox"


def test_a_short_password_is_refused(env, mail):
    client, headers, _, _ = env

    client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    response = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": token_from(mail[0][2]), "password": "short"},
    )
    assert response.status_code == 422


# ---- the token itself -----------------------------------------------------

def test_only_a_hash_of_the_link_is_stored(env, mail):
    """A copy of the database must not let anyone take over an account."""

    client, headers, _, Session = env
    session = Session()

    client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    token = token_from(mail[0][2])
    record = session.query(AccountToken).one()

    assert token not in record.token_hash
    assert record.token_hash != token
    assert len(record.token_hash) == 64


# ---- sessions end when the password changes ------------------------------

def test_resetting_a_password_signs_out_existing_sessions(env, mail):
    """
    A reset after a break-in has to remove the intruder, not just change
    what the owner types.
    """

    client, headers, _, _ = env
    old_session = headers("analyst@a.test")

    # The old token works right now.
    assert client.get("/api/v1/auth/me", headers=old_session).status_code == 200

    client.post("/api/v1/auth/forgot-password", json={"email": "analyst@a.test"})
    client.post(
        "/api/v1/auth/reset-password",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )

    assert client.get("/api/v1/auth/me", headers=old_session).status_code == 401


def test_deactivating_someone_ends_their_session_immediately(env):
    client, headers, _, Session = env
    session = Session()

    target = session.query(User).filter(User.email == "analyst@a.test").one()
    their_session = headers("analyst@a.test")

    assert client.get("/api/v1/auth/me", headers=their_session).status_code == 200

    client.patch(
        f"/api/v1/users/{target.id}/deactivate",
        headers=headers("org_admin@a.test"),
    )

    assert client.get("/api/v1/auth/me", headers=their_session).status_code == 401


def test_an_unaffected_user_stays_signed_in(env, mail):
    client, headers, _, _ = env
    admin_session = headers("org_admin@a.test")

    client.post("/api/v1/auth/forgot-password", json={"email": "analyst@a.test"})
    client.post(
        "/api/v1/auth/reset-password",
        json={"token": token_from(mail[0][2]), "password": NEW_PASSWORD},
    )

    assert client.get("/api/v1/auth/me", headers=admin_session).status_code == 200


def test_a_failed_email_hands_the_link_to_the_admin(env, monkeypatch):
    """
    Without this, a SEER with no mail server could create accounts that
    nobody could ever activate.
    """

    monkeypatch.setattr(
        account_access, "send_email",
        lambda to, subject, body: "Email is not configured on this SEER server.",
    )

    client, headers, login, _ = env

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["email_sent"] is False
    assert "token=" in body["invite_link"]

    # And the link actually works.
    accepted = client.post(
        "/api/v1/auth/accept-invite",
        json={"token": body["invite_link"].split("token=")[1], "password": NEW_PASSWORD},
    )
    assert accepted.status_code == 200
    assert login("new@a.test", NEW_PASSWORD).status_code == 200


def test_a_successful_email_does_not_expose_the_link(env, mail):
    """The link belongs in the recipient's inbox, not in an API response."""

    client, headers, _, _ = env

    response = client.post(
        "/api/v1/users/invite",
        headers=headers("org_admin@a.test"),
        json={"email": "new@a.test"},
    )

    assert response.json()["email_sent"] is True
    assert "invite_link" not in response.json()
