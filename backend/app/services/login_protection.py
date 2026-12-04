"""
Protection of SEER's own sign-in against password guessing.

Three limits apply inside a sliding 15-minute window:

  * same account + same address:  5 failures  -> that pair is blocked
  * same account, any address:   20 failures  -> the account is slowed
                                                 for everyone (stops a
                                                 distributed attack)
  * same address, any account:   30 failures  -> the address is blocked
                                                 (stops password spraying)

Why not simply lock the account after 5 failures? Because then anyone
could lock your administrator out just by typing wrong passwords. The
administrator signing in from their usual address is only affected by
the account-wide limit, which an attacker has to work much harder to
reach.

Attempts are stored in the database so limits survive restarts and
are shared by every worker. Requests made while blocked are not
stored, so an attacker cannot flood the table.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.login_attempt import LoginAttempt

WINDOW = timedelta(minutes=15)
PAIR_LIMIT = 5
ACCOUNT_LIMIT = 20
ADDRESS_LIMIT = 30
RETENTION = timedelta(days=30)


def normalize_email(value: str) -> str:
    return (value or "").strip().lower()[:255]


def _aware(value: datetime) -> datetime:
    # SQLite returns naive datetimes; PostgreSQL returns aware ones.
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _seconds_until_free(
    failure_times: list[datetime],
    limit: int,
    now: datetime,
) -> int:
    """
    How long until enough old failures leave the window for the count
    to drop below the limit. Zero when the count is already below it.
    """

    if len(failure_times) < limit:
        return 0

    ordered = sorted(_aware(item) for item in failure_times)
    blocking = ordered[len(ordered) - limit]
    seconds = (blocking + WINDOW - now).total_seconds()

    return max(1, int(seconds) + 1)


def seconds_until_allowed(
    db: Session,
    email: str,
    ip_address: str | None,
    now: datetime | None = None,
) -> int:
    """0 when the sign-in may proceed, else seconds the caller must wait."""

    now = now or datetime.now(timezone.utc)
    window_start = now - WINDOW
    email = normalize_email(email)

    # A successful sign-in clears the failure count for that account.
    last_success = (
        db.query(func.max(LoginAttempt.created_at))
        .filter(LoginAttempt.email == email, LoginAttempt.succeeded.is_(True))
        .scalar()
    )

    account_start = window_start

    if last_success is not None:
        account_start = max(window_start, _aware(last_success))

    account_failures = (
        db.query(LoginAttempt.created_at, LoginAttempt.ip_address)
        .filter(
            LoginAttempt.email == email,
            LoginAttempt.succeeded.is_(False),
            LoginAttempt.created_at > account_start,
        )
        .all()
    )

    waits = [
        _seconds_until_free(
            [created for created, _ in account_failures],
            ACCOUNT_LIMIT,
            now,
        )
    ]

    if ip_address:
        waits.append(
            _seconds_until_free(
                [
                    created
                    for created, address in account_failures
                    if address == ip_address
                ],
                PAIR_LIMIT,
                now,
            )
        )

        # Not reset by a success: an attacker could otherwise sign in
        # to an account of their own to wipe their failure count.
        address_failures = (
            db.query(LoginAttempt.created_at)
            .filter(
                LoginAttempt.ip_address == ip_address,
                LoginAttempt.succeeded.is_(False),
                LoginAttempt.created_at > window_start,
            )
            .all()
        )

        waits.append(
            _seconds_until_free(
                [created for (created,) in address_failures],
                ADDRESS_LIMIT,
                now,
            )
        )

    return max(waits)


def record_attempt(
    db: Session,
    email: str,
    ip_address: str | None,
    succeeded: bool,
    now: datetime | None = None,
) -> None:
    now = now or datetime.now(timezone.utc)

    db.add(
        LoginAttempt(
            email=normalize_email(email),
            ip_address=ip_address,
            succeeded=succeeded,
            created_at=now,
        )
    )


def purge_old_attempts(db: Session, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)

    db.query(LoginAttempt).filter(
        LoginAttempt.created_at < now - RETENTION
    ).delete(synchronize_session=False)
