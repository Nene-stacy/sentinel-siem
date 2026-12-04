"""Parse the timestamp formats that security sources commonly emit."""

from datetime import datetime, timedelta, timezone
from typing import Any

_RFC3164_FORMAT = "%b %d %H:%M:%S"
_ACCESS_LOG_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_timestamp(
    value: Any,
    now: datetime | None = None,
) -> datetime | None:
    """
    Return a UTC datetime, or None when the value is unusable.

    Supports ISO 8601 (with or without 'Z'), epoch seconds or
    milliseconds, RFC 3164 syslog ("Nov 28 15:02:01", no year),
    and Apache/Nginx access log time ("28/Nov/2026:15:02:01 +0100").
    """

    current = now or datetime.now(timezone.utc)

    if value is None or value == "":
        return None

    if isinstance(value, datetime):
        parsed = value

    elif isinstance(value, (int, float)):
        seconds = value / 1000 if value > 10_000_000_000 else value

        try:
            parsed = datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None

    else:
        text = str(value).strip()
        parsed = None

        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            pass

        if parsed is None:
            try:
                parsed = datetime.strptime(text, _ACCESS_LOG_FORMAT)
            except ValueError:
                pass

        if parsed is None:
            # RFC 3164 pads single-digit days with a space.
            compact = " ".join(text.split())

            try:
                parsed = datetime.strptime(
                    compact, _RFC3164_FORMAT
                ).replace(year=current.year, tzinfo=timezone.utc)
            except ValueError:
                return None

            # A December line read in January belongs to last year.
            if parsed > current + timedelta(days=1):
                parsed = parsed.replace(year=current.year - 1)

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)
