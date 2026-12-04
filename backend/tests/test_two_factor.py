"""
Two-step sign-in.

The properties that matter: a correct password alone is not a session,
the second step is rate limited like the first, backup codes work once,
and turning it off needs the password.
"""

import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.core.database import Base
from app.core.security import hash_password
from app.core.tenant import get_db
from app.models.organization import Organization
from app.models.user import User
from app.services import two_factor

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture
def env():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    seed = Session()
    org = Organization(name="Org a", slug="org-a")
    seed.add(org)
    seed.flush()
    seed.add(User(organization_id=org.id, email="admin@a.test",
                  password_hash=hash_password(PASSWORD), role="ORG_ADMIN", is_active=True))
    seed.commit()
    seed.close()

    def override_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_db
    yield TestClient(app), Session
    app.dependency_overrides.clear()


def sign_in(client, password=PASSWORD):
    return client.post("/api/v1/auth/login",
                       data={"username": "admin@a.test", "password": password})


def enable(client, Session):
    token = sign_in(client).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    secret = client.post("/api/v1/auth/two-factor/setup", headers=headers).json()["secret"]
    codes = client.post("/api/v1/auth/two-factor/confirm", headers=headers,
                        json={"code": two_factor.current_code(secret)}).json()["backup_codes"]
    return secret, codes, headers


# --- the algorithm -------------------------------------------------------


def test_a_generated_code_verifies():
    secret = two_factor.new_secret()

    assert two_factor.verify_code(secret, two_factor.current_code(secret)) is True


def test_a_wrong_code_is_refused():
    secret = two_factor.new_secret()

    assert two_factor.verify_code(secret, "000000") is False
    assert two_factor.verify_code(secret, "") is False
    assert two_factor.verify_code(secret, "abcdef") is False


def test_a_code_from_a_slightly_wrong_clock_still_works():
    # Phones drift. A code from thirty seconds ago is accepted.
    secret = two_factor.new_secret()
    now = time.time()

    assert two_factor.verify_code(secret, two_factor.current_code(secret, now - 30), now) is True


def test_a_code_from_long_ago_is_refused():
    secret = two_factor.new_secret()
    now = time.time()

    assert two_factor.verify_code(secret, two_factor.current_code(secret, now - 600), now) is False


def test_the_setup_address_is_one_an_authenticator_app_understands():
    uri = two_factor.provisioning_uri("JBSWY3DPEHPK3PXP", "admin@a.test")

    assert uri.startswith("otpauth://totp/SEER:admin%40a.test")
    assert "secret=JBSWY3DPEHPK3PXP" in uri


def test_a_backup_code_works_once():
    codes = two_factor.new_backup_codes(3)
    stored = two_factor.hash_backup_codes(codes)

    used, remaining = two_factor.consume_backup_code(stored, codes[0])
    assert used is True
    assert len(remaining) == 2

    again, _ = two_factor.consume_backup_code(remaining, codes[0])
    assert again is False


# --- signing in ----------------------------------------------------------


def test_without_two_factor_a_password_still_signs_you_in(env):
    client, _ = env
    body = sign_in(client).json()

    assert "access_token" in body


def test_with_two_factor_a_correct_password_is_not_a_session(env):
    client, Session = env
    enable(client, Session)

    body = sign_in(client).json()

    assert body.get("two_factor_required") is True
    assert "access_token" not in body
    assert body["challenge"]


def test_the_code_completes_the_sign_in(env):
    client, Session = env
    secret, _, _ = enable(client, Session)
    challenge = sign_in(client).json()["challenge"]

    body = client.post("/api/v1/auth/login/two-factor",
                       json={"challenge": challenge,
                             "code": two_factor.current_code(secret)}).json()

    assert "access_token" in body


def test_a_wrong_code_does_not(env):
    client, Session = env
    enable(client, Session)
    challenge = sign_in(client).json()["challenge"]

    response = client.post("/api/v1/auth/login/two-factor",
                           json={"challenge": challenge, "code": "000000"})

    assert response.status_code == 401


def test_a_backup_code_signs_you_in_and_is_then_spent(env):
    client, Session = env
    _, codes, _ = enable(client, Session)

    first = client.post("/api/v1/auth/login/two-factor",
                        json={"challenge": sign_in(client).json()["challenge"],
                              "code": codes[0]})
    assert first.status_code == 200
    assert first.json()["backup_codes_remaining"] == 9

    second = client.post("/api/v1/auth/login/two-factor",
                         json={"challenge": sign_in(client).json()["challenge"],
                               "code": codes[0]})
    assert second.status_code == 401


def test_a_made_up_challenge_is_refused(env):
    client, Session = env
    enable(client, Session)

    response = client.post("/api/v1/auth/login/two-factor",
                           json={"challenge": "not-a-token", "code": "123456"})

    assert response.status_code == 401


def test_a_challenge_cannot_be_used_as_a_session_token(env):
    # It says "this password was correct", nothing more.
    client, Session = env
    enable(client, Session)
    challenge = sign_in(client).json()["challenge"]

    response = client.get("/api/v1/auth/me",
                          headers={"Authorization": f"Bearer {challenge}"})

    assert response.status_code == 401


def test_the_wrong_password_never_reaches_the_second_step(env):
    client, Session = env
    enable(client, Session)

    response = sign_in(client, password="wrong-password")

    assert response.status_code == 401
    assert "challenge" not in response.json()


# --- turning it on and off -----------------------------------------------


def test_setup_does_not_change_sign_in_until_it_is_confirmed(env):
    client, Session = env
    token = sign_in(client).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    client.post("/api/v1/auth/two-factor/setup", headers=headers)

    # A half-finished setup must not lock anybody out.
    assert "access_token" in sign_in(client).json()


def test_confirming_with_a_wrong_code_does_not_switch_it_on(env):
    client, Session = env
    token = sign_in(client).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    client.post("/api/v1/auth/two-factor/setup", headers=headers)

    response = client.post("/api/v1/auth/two-factor/confirm", headers=headers,
                           json={"code": "000000"})

    assert response.status_code == 400
    assert "access_token" in sign_in(client).json()


def test_backup_codes_are_shown_once_and_stored_only_as_hashes(env):
    client, Session = env
    _, codes, _ = enable(client, Session)

    db = Session()
    stored = db.query(User).first().totp_backup_codes

    assert len(codes) == 10
    assert all(code not in stored for code in codes)


def test_turning_it_off_needs_the_password(env):
    client, Session = env
    secret, _, _ = enable(client, Session)
    challenge = sign_in(client).json()["challenge"]
    token = client.post("/api/v1/auth/login/two-factor",
                        json={"challenge": challenge,
                              "code": two_factor.current_code(secret)}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    refused = client.post("/api/v1/auth/two-factor/disable", headers=headers,
                          json={"password": "not-the-password"})
    assert refused.status_code == 401

    accepted = client.post("/api/v1/auth/two-factor/disable", headers=headers,
                           json={"password": PASSWORD})
    assert accepted.status_code == 200
    assert "access_token" in sign_in(client).json()
