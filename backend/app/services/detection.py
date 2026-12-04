from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.detection_rule import DetectionRule
from app.models.event import Event
from app.services.automated_response import (
    evaluate_automated_responses,
)


DEFAULT_RULE_NAME = "repeated_failed_logins"
CORRELATION_RULE_NAME = "failed_logins_followed_by_success"
PORT_SCAN_RULE_NAME = "port_scan"

PORT_SCAN_EVENT_TYPES = (
    "firewall_deny",
    "firewall_allow",
    "network_connection",
)

DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW_MINUTES = 5
DEFAULT_SEVERITY = 4
DEFAULT_ALERT_COOLDOWN_MINUTES = 10


def _as_utc(value: datetime) -> datetime:
    """Normalize a timestamp to UTC, including naive database values."""

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _event_is_newer(
    candidate: Event,
    previous: Event | None,
) -> bool:
    """Check whether the candidate is newer than the tracked event."""

    if previous is None:
        return True

    candidate_time = _as_utc(candidate.timestamp)
    previous_time = _as_utc(previous.timestamp)

    if candidate_time != previous_time:
        return candidate_time > previous_time

    # Use database IDs for deterministic ordering when timestamps match.
    return candidate.id > previous.id


def detect_failed_logins(
    db: Session,
    tenant_id: int,
    threshold: int = DEFAULT_THRESHOLD,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    now: datetime | None = None,
    rule_name: str = DEFAULT_RULE_NAME,
    severity: int = DEFAULT_SEVERITY,
    rule_id: int | None = None,
    cooldown_minutes: int = DEFAULT_ALERT_COOLDOWN_MINUTES,
) -> list[Alert]:
    """
    Detect repeated authentication failures from the same source IP.

    Existing open or acknowledged alerts are retained. A resolved alert
    can have a new linked alert created only when newer qualifying
    activity occurs after the cooldown.

    The tenant ID must come from the authenticated organization's context.
    """

    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    if not 1 <= severity <= 5:
        raise ValueError("severity must be between 1 and 5")

    if cooldown_minutes < 1:
        raise ValueError("cooldown_minutes must be at least 1")

    current_time = _as_utc(now or datetime.now(timezone.utc))
    cutoff_time = current_time - timedelta(minutes=window_minutes)

    # Never mix events belonging to different organizations.
    recent_events = (
        db.query(Event)
        .filter(
            Event.tenant_id == tenant_id,
            Event.event_type == "authentication_failure",
            Event.timestamp >= cutoff_time,
            Event.timestamp <= current_time,
            Event.source_ip.isnot(None),
        )
        .order_by(Event.timestamp.desc(), Event.id.desc())
        .all()
    )

    events_by_ip: dict[str, list[Event]] = defaultdict(list)

    for event in recent_events:
        events_by_ip[event.source_ip].append(event)

    generated_alerts: list[Alert] = []
    database_changed = False

    for source_ip, events in events_by_ip.items():
        if len(events) < threshold:
            continue

        # Identify the rule/source combination.
        if rule_id is None:
            correlation_key = f"{DEFAULT_RULE_NAME}:{source_ip}"
        else:
            correlation_key = (
                f"{DEFAULT_RULE_NAME}:rule-{rule_id}:{source_ip}"
            )

        # Support both legacy stable keys and incident-specific keys.
        existing_alert = (
            db.query(Alert)
            .filter(
                Alert.tenant_id == tenant_id,
                or_(
                    Alert.deduplication_key == correlation_key,
                    Alert.deduplication_key.like(
                        f"{correlation_key}:incident-%"
                    ),
                ),
            )
            .order_by(
                Alert.detected_at.desc(),
                Alert.id.desc(),
            )
            .first()
        )

        latest_event = events[0]

        if existing_alert is not None:
            previous_event = (
                db.get(Event, existing_alert.event_id)
                if existing_alert.event_id is not None
                else None
            )

            # Re-running detection over the same activity must not
            # create another incident.
            if not _event_is_newer(latest_event, previous_event):
                continue

            previous_status = existing_alert.status.upper()

            if previous_status != "RESOLVED":
                # Track the most recent activity considered for this
                # active alert so it is not reused as a new incident.
                existing_alert.event_id = latest_event.id
                database_changed = True
                continue

            cooldown_ends_at = (
                _as_utc(existing_alert.detected_at)
                + timedelta(minutes=cooldown_minutes)
            )

            # Suppress another alert while the cooldown is active.
            if _as_utc(latest_event.timestamp) < cooldown_ends_at:
                existing_alert.event_id = latest_event.id
                database_changed = True
                continue

        usernames = sorted({
            event.username
            for event in events
            if event.username
        })

        username_summary = (
            ", ".join(usernames) if usernames else "unknown"
        )

        # Each distinct incident gets its own deduplication key.
        deduplication_key = (
            f"{correlation_key}:incident-{latest_event.id}"
        )

        new_alert = Alert(
            tenant_id=tenant_id,
            event_id=latest_event.id,
            previous_alert_id=(
                existing_alert.id
                if existing_alert is not None
                else None
            ),
            alert_type="SENTINEL",
            source="sentinel",
            source_alert_id=None,
            deduplication_key=deduplication_key,
            rule_name=rule_name,
            title=f"Repeated failed logins from {source_ip}",
            description=(
                f"Detected {len(events)} authentication failures "
                f"from source IP {source_ip} within "
                f"{window_minutes} minutes. "
                f"Associated usernames: {username_summary}."
            ),
            severity=severity,
            status="OPEN",
            detected_at=current_time,
        )

        try:
            with db.begin_nested():
                db.add(new_alert)
                db.flush()

            generated_alerts.append(new_alert)
            database_changed = True

        except IntegrityError:
            # Another detection run may have created the incident first.
            continue

    if database_changed:
        db.commit()

        for alert in generated_alerts:
            db.refresh(alert)
            evaluate_automated_responses(db, alert)

    return generated_alerts


def detect_failed_logins_followed_by_success(
    db: Session,
    tenant_id: int,
    threshold: int = 3,
    window_minutes: int = 10,
    now: datetime | None = None,
    severity: int = 4,
    rule_name: str = CORRELATION_RULE_NAME,
    rule_id: int | None = None,
) -> list[Alert]:
    """
    Correlate repeated authentication failures followed by a success.

    A correlation is created when at least `threshold` failures precede
    a successful login within the configured time window.

    A failed event matches a successful event when they share a username
    OR a source IP. All event searches are restricted to one organization.

    This sequence is a suspicious signal for investigation, not proof
    that an account has been compromised.
    """

    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    if not 1 <= severity <= 5:
        raise ValueError("severity must be between 1 and 5")

    current_time = _as_utc(now or datetime.now(timezone.utc))
    cutoff_time = current_time - timedelta(minutes=window_minutes)

    # Examine successful logins within the recent detection window.
    successful_events = (
        db.query(Event)
        .filter(
            Event.tenant_id == tenant_id,
            Event.event_type == "authentication_success",
            Event.timestamp >= cutoff_time,
            Event.timestamp <= current_time,
        )
        .order_by(Event.timestamp.asc(), Event.id.asc())
        .all()
    )

    generated_alerts: list[Alert] = []

    for success_event in successful_events:
        success_time = _as_utc(success_event.timestamp)

        # We need an identifier to relate the failure events to this login.
        match_conditions = []

        if success_event.source_ip:
            match_conditions.append(
                Event.source_ip == success_event.source_ip
            )

        if success_event.username:
            match_conditions.append(
                Event.username == success_event.username
            )

        if not match_conditions:
            continue

        lookback_time = success_time - timedelta(
            minutes=window_minutes
        )

        # Count only failures that occurred before the successful login.
        # The tenant filter is mandatory for organization isolation.
        failures = (
            db.query(Event)
            .filter(
                Event.tenant_id == tenant_id,
                Event.event_type == "authentication_failure",
                Event.timestamp >= lookback_time,
                Event.timestamp < success_time,
                or_(*match_conditions),
            )
            .order_by(Event.timestamp.desc(), Event.id.desc())
            .all()
        )

        if len(failures) < threshold:
            continue

        # Include the saved rule ID when present, so separate rules
        # can each track the same successful-login event independently.
        if rule_id is None:
            deduplication_key = (
                "failed-login-success:v1:"
                f"success-event-{success_event.id}"
            )
        else:
            deduplication_key = (
                "failed-login-success:v1:"
                f"rule-{rule_id}:"
                f"success-event-{success_event.id}"
            )

        existing_alert = (
            db.query(Alert)
            .filter(
                Alert.tenant_id == tenant_id,
                Alert.deduplication_key == deduplication_key,
            )
            .first()
        )

        if existing_alert is not None:
            continue

        context_parts = []

        if success_event.username:
            context_parts.append(
                f"username={success_event.username}"
            )

        if success_event.source_ip:
            context_parts.append(
                f"source_ip={success_event.source_ip}"
            )

        context_summary = ", ".join(context_parts)

        related_event_ids = ", ".join(
            str(event.id) for event in failures[:10]
        )

        identity = (
            success_event.username
            or success_event.source_ip
            or f"event {success_event.id}"
        )

        alert = Alert(
            tenant_id=tenant_id,
            event_id=success_event.id,
            previous_alert_id=None,
            alert_type="SENTINEL",
            source="sentinel",
            source_alert_id=None,
            deduplication_key=deduplication_key,
            rule_name=rule_name,
            title=(
                "Successful login following repeated failures: "
                f"{identity}"
            )[:255],
            description=(
                f"Detected {len(failures)} failed authentication "
                f"attempts followed by a successful login within "
                f"{window_minutes} minutes. "
                f"Matching context: {context_summary}. "
                f"Related failed event IDs: {related_event_ids}. "
                "Investigate this sequence to determine whether "
                "the successful login was legitimate."
            ),
            severity=severity,
            status="OPEN",
            detected_at=current_time,
        )

        try:
            with db.begin_nested():
                db.add(alert)
                db.flush()

            generated_alerts.append(alert)

        except IntegrityError:
            # Another detection run may have created this alert first.
            continue

    if generated_alerts:
        db.commit()

        for alert in generated_alerts:
            db.refresh(alert)
            evaluate_automated_responses(db, alert)

    return generated_alerts


def detect_port_scan(
    db: Session,
    tenant_id: int,
    threshold: int = 20,
    window_minutes: int = 5,
    now: datetime | None = None,
    severity: int = 4,
    rule_name: str = PORT_SCAN_RULE_NAME,
    rule_id: int | None = None,
) -> list[Alert]:
    """
    Detect one source IP touching many distinct ports in a window.

    Uses firewall and network connection events from any source.
    While a scan alert for an IP is open, further scanning updates
    that alert instead of creating new ones.
    """

    if threshold < 2:
        raise ValueError("threshold must be at least 2")

    current_time = _as_utc(now or datetime.now(timezone.utc))
    cutoff_time = current_time - timedelta(minutes=window_minutes)

    events = (
        db.query(Event)
        .filter(
            Event.tenant_id == tenant_id,
            Event.event_type.in_(PORT_SCAN_EVENT_TYPES),
            Event.timestamp >= cutoff_time,
            Event.timestamp <= current_time,
            Event.source_ip.isnot(None),
            Event.destination_port.isnot(None),
        )
        .order_by(Event.timestamp.desc(), Event.id.desc())
        .limit(20000)
        .all()
    )

    ports_by_ip: dict[str, set] = defaultdict(set)
    targets_by_ip: dict[str, set] = defaultdict(set)
    latest_by_ip: dict[str, Event] = {}

    for event in events:
        ports_by_ip[event.source_ip].add(event.destination_port)

        if event.destination_ip:
            targets_by_ip[event.source_ip].add(event.destination_ip)

        latest_by_ip.setdefault(event.source_ip, event)

    generated: list[Alert] = []
    changed = False

    for source_ip, ports in ports_by_ip.items():
        if len(ports) < threshold:
            continue

        key = (
            f"{PORT_SCAN_RULE_NAME}:{source_ip}"
            if rule_id is None
            else f"{PORT_SCAN_RULE_NAME}:rule-{rule_id}:{source_ip}"
        )
        latest = latest_by_ip[source_ip]

        active = (
            db.query(Alert)
            .filter(
                Alert.tenant_id == tenant_id,
                Alert.deduplication_key.like(f"{key}:%"),
                Alert.status.in_(("OPEN", "ACKNOWLEDGED")),
            )
            .first()
        )

        if active is not None:
            if active.event_id != latest.id:
                active.event_id = latest.id
                changed = True
            continue

        sample_ports = ", ".join(str(port) for port in sorted(ports)[:25])
        targets = sorted(targets_by_ip[source_ip])

        alert = Alert(
            tenant_id=tenant_id,
            event_id=latest.id,
            previous_alert_id=None,
            alert_type="SENTINEL",
            source="sentinel",
            source_alert_id=None,
            deduplication_key=f"{key}:event-{latest.id}",
            rule_name=rule_name,
            title=f"Port scan from {source_ip}",
            description=(
                f"{source_ip} contacted {len(ports)} distinct ports on "
                f"{len(targets) or 'unknown'} host(s) within "
                f"{window_minutes} minutes. Ports: {sample_ports}"
                f"{' ...' if len(ports) > 25 else ''}. "
                f"Targets: {', '.join(targets[:10]) or 'unknown'}. "
                "MITRE ATT&CK T1046."
            ),
            severity=severity,
            status="OPEN",
            detected_at=current_time,
        )

        try:
            with db.begin_nested():
                db.add(alert)
                db.flush()

            generated.append(alert)
            changed = True
        except IntegrityError:
            continue

    if changed:
        db.commit()

        for alert in generated:
            db.refresh(alert)
            evaluate_automated_responses(db, alert)

    return generated


def detect_configured_rules(
    db: Session,
    tenant_id: int,
    now: datetime | None = None,
) -> list[Alert]:
    """
    Run enabled, supported saved rules for one organization.

    Organizations without saved rules retain the legacy default
    failed-login detection behavior.
    """

    rules = (
        db.query(DetectionRule)
        .filter(
            DetectionRule.organization_id == tenant_id,
        )
        .order_by(DetectionRule.id.asc())
        .all()
    )

    generated_alerts: list[Alert] = []

    # Brute-force detection is on by default. It is replaced only by
    # the organization's own failed-login rules (enabled or disabled),
    # so adding an unrelated rule such as port_scan never turns it off.
    if not any(rule.rule_type == DEFAULT_RULE_NAME for rule in rules):
        generated_alerts.extend(
            detect_failed_logins(
                db=db,
                tenant_id=tenant_id,
                threshold=DEFAULT_THRESHOLD,
                window_minutes=DEFAULT_WINDOW_MINUTES,
                now=now,
            )
        )

    for rule in rules:
        if not rule.is_enabled:
            continue

        if rule.rule_type == DEFAULT_RULE_NAME:
            generated_alerts.extend(
                detect_failed_logins(
                    db=db,
                    tenant_id=tenant_id,
                    threshold=rule.threshold,
                    window_minutes=rule.window_minutes,
                    now=now,
                    rule_name=rule.name,
                    severity=rule.severity,
                    rule_id=rule.id,
                )
            )

        elif rule.rule_type == PORT_SCAN_RULE_NAME:
            generated_alerts.extend(
                detect_port_scan(
                    db=db,
                    tenant_id=tenant_id,
                    threshold=max(rule.threshold, 2),
                    window_minutes=rule.window_minutes,
                    now=now,
                    severity=rule.severity,
                    rule_name=rule.name,
                    rule_id=rule.id,
                )
            )

        elif rule.rule_type == CORRELATION_RULE_NAME:
            generated_alerts.extend(
                detect_failed_logins_followed_by_success(
                    db=db,
                    tenant_id=tenant_id,
                    threshold=rule.threshold,
                    window_minutes=rule.window_minutes,
                    now=now,
                    severity=rule.severity,
                    rule_name=rule.name,
                    rule_id=rule.id,
                )
            )

    return generated_alerts