"""
Holding one noisy sender to a fair share, whatever SEER is running on.

The original limiter counted in memory, which is exactly right while SEER
runs a single API process — and silently wrong the moment it runs more
than one, because each process would allow the full quota and the real
limit would quietly become double, or quadruple. A limit that depends on
deployment detail nobody remembers is not a limit.

So the limiter is chosen from the same setting that decides how many
processes run. One process keeps the in-memory counter, which costs
nothing on the ingest path. More than one shares a counter in the
database, which costs a write per request and is the price of the limit
meaning what it says.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session


logger = logging.getLogger(__name__)


def configured_workers() -> int:
    raw = os.getenv("SEER_API_WORKERS", "1").strip()

    try:
        return max(1, int(raw))
    except ValueError:
        return 1


class MemoryLimiter:
    """A sliding window held in this process. Correct for a single worker."""

    def __init__(self, limit: int, window: int):
        self.limit = limit
        self.window = window
        self._hits: dict[int, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: int, db: Session | None = None) -> bool:
        now = time.monotonic()

        with self._lock:
            hits = self._hits[key]

            while hits and now - hits[0] > self.window:
                hits.popleft()

            if len(hits) >= self.limit:
                return False

            hits.append(now)
            return True


class DatabaseLimiter:
    """
    A counter every API process shares.

    Fixed windows rather than a sliding one: a sliding window needs a row
    per request, and this needs one row per sender per window. A sender
    can therefore burst across a window boundary, which is an acceptable
    trade for not writing a row per request on the ingest path.
    """

    def __init__(self, limit: int, window: int):
        self.limit = limit
        self.window = window

    def allow(self, key: int, db: Session | None = None) -> bool:
        if db is None:
            # Without a session there is nothing to share through. Allowing
            # the request is the safer failure: SEER dropping real security
            # events because its limiter lost its database would be worse
            # than a sender briefly exceeding its quota.
            logger.warning("Shared rate limiter called without a database session")
            return True

        now = datetime.now(timezone.utc)
        bucket = int(now.timestamp()) // self.window

        try:
            # One statement: insert the window or add to it, and return the
            # count. Two processes arriving together are serialised by the
            # primary key rather than by a lock SEER has to hold.
            row = db.execute(
                text(
                    """
                    INSERT INTO rate_limit_buckets (credential_id, window_start, hits)
                    VALUES (:credential_id, :window_start, 1)
                    ON CONFLICT (credential_id, window_start)
                    DO UPDATE SET hits = rate_limit_buckets.hits + 1
                    RETURNING hits
                    """
                ),
                {"credential_id": key, "window_start": bucket},
            ).first()
            db.commit()

        except Exception:
            db.rollback()
            logger.exception("Shared rate limiter failed; allowing the request")
            return True

        return bool(row) and row[0] <= self.limit


def build_limiter(limit: int, window: int):
    """The limiter that is correct for how SEER is actually running."""

    workers = configured_workers()

    if workers > 1:
        logger.info(
            "SEER is running %d API workers; using the shared rate limiter.", workers
        )
        return DatabaseLimiter(limit, window)

    return MemoryLimiter(limit, window)


def purge_old_buckets(db: Session, window: int, keep_windows: int = 10) -> int:
    """Drop counters nobody will read again. Called by the retention job."""

    cutoff = (int(datetime.now(timezone.utc).timestamp()) // window) - keep_windows

    try:
        result = db.execute(
            text("DELETE FROM rate_limit_buckets WHERE window_start < :cutoff"),
            {"cutoff": cutoff},
        )
        db.commit()
        return result.rowcount or 0

    except Exception:
        db.rollback()
        logger.exception("Could not purge rate limit buckets")
        return 0
