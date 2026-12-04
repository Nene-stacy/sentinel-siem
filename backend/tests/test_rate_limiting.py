"""
Rate limiting that means the same thing however SEER is deployed.

The bug being guarded against is quiet: counting in memory while running
several API processes lets every process allow the full quota, so the
real limit becomes a multiple of the configured one and nobody notices.
"""

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app  # noqa: F401  (registers the models)
from app.core.database import Base
from app.services import rate_limiting


@pytest.fixture
def db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    # The table belongs to a migration rather than a model, so the test
    # creates the same shape by hand.
    session.execute(text("""
        CREATE TABLE IF NOT EXISTS rate_limit_buckets (
            credential_id INTEGER NOT NULL,
            window_start BIGINT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (credential_id, window_start)
        )
    """))
    session.commit()
    yield session
    session.close()


# --- choosing the right one ---------------------------------------------


def test_one_worker_counts_in_memory(monkeypatch):
    monkeypatch.setenv("SEER_API_WORKERS", "1")

    assert isinstance(rate_limiting.build_limiter(10, 60), rate_limiting.MemoryLimiter)


def test_several_workers_share_a_counter(monkeypatch):
    # The whole point: the limit must not multiply by the worker count.
    monkeypatch.setenv("SEER_API_WORKERS", "4")

    assert isinstance(rate_limiting.build_limiter(10, 60), rate_limiting.DatabaseLimiter)


def test_a_nonsense_worker_count_is_treated_as_one(monkeypatch):
    monkeypatch.setenv("SEER_API_WORKERS", "lots")

    assert rate_limiting.configured_workers() == 1


# --- the in-memory limiter ----------------------------------------------


def test_requests_are_allowed_up_to_the_limit():
    limiter = rate_limiting.MemoryLimiter(3, 60)

    assert [limiter.allow(1) for _ in range(4)] == [True, True, True, False]


def test_senders_are_counted_separately():
    limiter = rate_limiting.MemoryLimiter(2, 60)
    limiter.allow(1)
    limiter.allow(1)

    assert limiter.allow(2) is True


# --- the shared limiter -------------------------------------------------


def test_the_shared_limiter_counts_across_processes(db):
    # Two limiter objects stand in for two API workers.
    worker_a = rate_limiting.DatabaseLimiter(3, 60)
    worker_b = rate_limiting.DatabaseLimiter(3, 60)

    assert worker_a.allow(7, db) is True
    assert worker_b.allow(7, db) is True
    assert worker_a.allow(7, db) is True
    # Four requests against a limit of three, split across both workers.
    assert worker_b.allow(7, db) is False


def test_the_shared_limiter_counts_senders_separately(db):
    limiter = rate_limiting.DatabaseLimiter(1, 60)
    limiter.allow(1, db)

    assert limiter.allow(2, db) is True


def test_a_request_is_allowed_when_the_shared_counter_is_broken(db):
    # Dropping real security events because the limiter lost its database
    # would be worse than a sender briefly exceeding its quota.
    limiter = rate_limiting.DatabaseLimiter(1, 60)
    db.execute(text("DROP TABLE rate_limit_buckets"))
    db.commit()

    assert limiter.allow(1, db) is True


def test_a_shared_limiter_without_a_session_allows_rather_than_blocks():
    limiter = rate_limiting.DatabaseLimiter(1, 60)

    assert limiter.allow(1, None) is True


def test_old_counters_are_purged(db):
    limiter = rate_limiting.DatabaseLimiter(5, 60)
    limiter.allow(1, db)
    db.execute(text("UPDATE rate_limit_buckets SET window_start = 1"))
    db.commit()

    removed = rate_limiting.purge_old_buckets(db, 60)

    assert removed == 1
    assert db.execute(text("SELECT COUNT(*) FROM rate_limit_buckets")).scalar() == 0
