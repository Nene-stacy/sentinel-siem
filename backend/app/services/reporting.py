"""
Reports: what happened over a period, written for the person who has to
act on it.

SEER's reader usually runs IT for an organization with no security team,
and may be handing the report to a director who has never seen an alert.
So a report is not a database dump with a title on top. Each one carries
a short written account of the period alongside the figures, and the
wording changes with what the numbers actually say.

A report is built on demand and is not stored. Running the same report
twice over the same period gives the same answer, because it is derived
from the alerts, incidents and actions already on record.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.data_source import DataSource
from app.models.event import Event
from app.models.incident import Incident
from app.models.playbook import PlaybookRun
from app.models.response_action import ResponseAction
from app.models.vulnerability import VulnerabilityFinding, VulnerabilityTarget
from app.models.user import User


logger = logging.getLogger(__name__)


# Report kinds the API will build. Keeping them in one place means the
# page, the CSV export and any future scheduled delivery all agree on
# what exists.
REPORT_TYPES: dict[str, dict[str, str]] = {
    "security_summary": {
        "title": "Security summary",
        "audience": "For management",
        "description": (
            "What happened over the period, what SEER handled on its own, "
            "and what still needs a person."
        ),
    },
    "alert_detail": {
        "title": "Alert and incident detail",
        "audience": "For whoever works the alerts",
        "description": (
            "Every alert and incident raised in the period, with severity, "
            "status and how it ended."
        ),
    },
    "response_record": {
        "title": "Response and automation record",
        "audience": "Evidence trail",
        "description": (
            "Every automated action and playbook run: what was attempted, "
            "who approved it, and what came of it."
        ),
    },
    "vulnerability_assessment": {
        "title": "Vulnerability assessment",
        "audience": "What to fix, worst first",
        "description": (
            "Everything SEER found wrong across web applications, servers "
            "and exposed network services, with the fix for each and what "
            "has been fixed since last time."
        ),
    },
    "coverage": {
        "title": "Monitoring coverage",
        "audience": "For whoever runs the systems",
        "description": (
            "Which machines and tools are reporting to SEER, and which have "
            "gone quiet."
        ),
    },
}

SEVERITY_NAMES = {
    5: "Critical",
    4: "High",
    3: "Medium",
    2: "Low",
    1: "Informational",
}

# An alert at or above this severity is one a person is expected to look
# at. It matches the floor SEER uses before it contacts anybody, so the
# report and the notifications tell the same story.
ATTENTION_SEVERITY = 3

# A source that has sent nothing for this long is treated as silent. Long
# enough to survive a reboot or a weekend patch window, short enough that
# a machine which stopped reporting on Monday is named by Tuesday.
SILENT_AFTER = timedelta(hours=24)


class ReportError(ValueError):
    """The requested report cannot be built as asked."""


def resolve_period(
    period: str | None,
    start: datetime | None,
    end: datetime | None,
    now: datetime | None = None,
) -> tuple[datetime, datetime, str]:
    """
    Work out the window a report covers.

    Named periods are the common case and end at the current moment
    rather than at midnight, so a report run at noon includes the morning.
    Explicit dates win when both are given.
    """

    now = now or datetime.now(timezone.utc)

    if start is not None and end is not None:
        if end <= start:
            raise ReportError("The end of the period must be after its start.")

        return start, end, "custom"

    windows = {
        "last_7_days": timedelta(days=7),
        "last_30_days": timedelta(days=30),
        "last_90_days": timedelta(days=90),
        "last_24_hours": timedelta(hours=24),
    }

    name = period or "last_30_days"
    span = windows.get(name)

    if span is None:
        raise ReportError(
            "Unknown period. Use last_24_hours, last_7_days, last_30_days "
            "or last_90_days, or give both a start and an end date."
        )

    return now - span, now, name


def _aware(value: datetime | None) -> datetime | None:
    """
    Treat a stored timestamp as UTC when the database handed it back
    without a timezone, which SQLite does and Postgres does not.
    """

    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value


def _counts_by(rows: list[Any]) -> dict[str, int]:
    counted: dict[str, int] = {}

    for value in rows:
        key = str(value)
        counted[key] = counted.get(key, 0) + 1

    return counted


def _hours_between(later: datetime | None, earlier: datetime | None) -> float | None:
    later, earlier = _aware(later), _aware(earlier)

    if later is None or earlier is None:
        return None

    return round((later - earlier).total_seconds() / 3600, 1)


def _median(values: list[float]) -> float | None:
    if not values:
        return None

    ordered = sorted(values)
    middle = len(ordered) // 2

    if len(ordered) % 2 == 1:
        return round(ordered[middle], 1)

    return round((ordered[middle - 1] + ordered[middle]) / 2, 1)


def _alerts_in(db: Session, tenant_id: int, start: datetime, end: datetime) -> list[Alert]:
    return (
        db.query(Alert)
        .filter(
            Alert.tenant_id == tenant_id,
            Alert.detected_at >= start,
            Alert.detected_at <= end,
        )
        .order_by(Alert.detected_at.desc())
        .all()
    )


def _incidents_in(db: Session, tenant_id: int, start: datetime, end: datetime) -> list[Incident]:
    return (
        db.query(Incident)
        .filter(
            Incident.tenant_id == tenant_id,
            Incident.created_at >= start,
            Incident.created_at <= end,
        )
        .order_by(Incident.created_at.desc())
        .all()
    )


def _responses_in(
    db: Session, tenant_id: int, start: datetime, end: datetime
) -> list[ResponseAction]:
    return (
        db.query(ResponseAction)
        .filter(
            ResponseAction.tenant_id == tenant_id,
            ResponseAction.requested_at >= start,
            ResponseAction.requested_at <= end,
        )
        .order_by(ResponseAction.requested_at.desc())
        .all()
    )


def _user_names(db: Session, tenant_id: int, ids: set[int]) -> dict[int, str]:
    if not ids:
        return {}

    rows = (
        db.query(User.id, User.email)
        .filter(User.organization_id == tenant_id, User.id.in_(ids))
        .all()
    )

    return {row[0]: row[1] for row in rows}


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    word = singular if count == 1 else (plural or singular + "s")
    return f"{count} {word}"


def security_summary(
    db: Session, tenant_id: int, start: datetime, end: datetime
) -> dict[str, Any]:
    """
    The report for someone who wants to know whether the organization is
    all right, not which rule fired.
    """

    alerts = _alerts_in(db, tenant_id, start, end)
    incidents = _incidents_in(db, tenant_id, start, end)
    responses = _responses_in(db, tenant_id, start, end)

    # The same length of time immediately before, so the report can say
    # whether things are getting busier without the reader doing sums.
    span = end - start
    previous = _alerts_in(db, tenant_id, start - span, start)

    by_severity = _counts_by([alert.severity for alert in alerts])
    needs_attention = [a for a in alerts if a.severity >= ATTENTION_SEVERITY]
    still_open = [a for a in alerts if a.status not in ("CLOSED", "RESOLVED")]

    automatic = [r for r in responses if r.source != "HUMAN"]
    succeeded = [r for r in responses if r.status == "SUCCEEDED"]
    awaiting = [r for r in responses if r.status == "PENDING_APPROVAL"]

    # How long it took to close what was closed, which is the one number
    # a director tends to ask for.
    closed_times = [
        hours
        for hours in (
            _hours_between(incident.resolved_at or incident.closed_at, incident.created_at)
            for incident in incidents
        )
        if hours is not None
    ]

    change = len(alerts) - len(previous)

    return {
        "headline": {
            "alerts": len(alerts),
            "needing_attention": len(needs_attention),
            "still_open": len(still_open),
            "incidents": len(incidents),
            "actions_taken": len(succeeded),
            "actions_automatic": len(automatic),
            "awaiting_approval": len(awaiting),
            "previous_period_alerts": len(previous),
            "change_vs_previous": change,
            "median_hours_to_close": _median(closed_times),
        },
        "by_severity": [
            {
                "severity": severity,
                "label": SEVERITY_NAMES[severity],
                "count": by_severity.get(str(severity), 0),
            }
            for severity in (5, 4, 3, 2, 1)
        ],
        "busiest_rules": [
            {"rule": rule, "count": count}
            for rule, count in sorted(
                _counts_by([a.rule_name or a.alert_type for a in alerts]).items(),
                key=lambda pair: pair[1],
                reverse=True,
            )[:5]
        ],
        "open_items": [
            {
                "id": alert.id,
                "title": alert.title,
                "severity": alert.severity,
                "severity_label": SEVERITY_NAMES.get(alert.severity, str(alert.severity)),
                "status": alert.status,
                "detected_at": _aware(alert.detected_at),
                "recommendation": (alert.ai_recommendation or {}).get("recommendation")
                if isinstance(alert.ai_recommendation, dict)
                else None,
            }
            for alert in sorted(
                still_open, key=lambda a: (a.severity, a.detected_at), reverse=True
            )[:10]
        ],
    }


def _narrative(summary: dict[str, Any], period_label: str) -> list[str]:
    """
    The written account at the top of the summary report.

    Deliberately paragraphs rather than bullets: this part gets read by
    someone who will not study a table, and a quiet period should read as
    reassurance rather than as an empty page.
    """

    head = summary["headline"]
    lines: list[str] = []

    if head["alerts"] == 0:
        lines.append(
            f"SEER raised no alerts {period_label}. Either nothing matched a "
            "detection rule, or nothing was reporting in. The coverage report "
            "says which of the two it was."
        )
        return lines

    opening = (
        f"SEER raised {_plural(head['alerts'], 'alert')} {period_label}, "
        f"of which {head['needing_attention']} "
        f"{'was' if head['needing_attention'] == 1 else 'were'} serious enough "
        "to put in front of a person."
    )

    if head["previous_period_alerts"]:
        change = head["change_vs_previous"]

        if change > 0:
            opening += f" That is {change} more than the period before."
        elif change < 0:
            opening += f" That is {abs(change)} fewer than the period before."
        else:
            opening += " That is the same as the period before."

    lines.append(opening)

    if head["actions_taken"]:
        acted = (
            f"SEER carried out {_plural(head['actions_taken'], 'response action')} "
            "successfully"
        )

        if head["actions_automatic"]:
            acted += (
                f", {head['actions_automatic']} of which "
                f"{'was' if head['actions_automatic'] == 1 else 'were'} started "
                "automatically rather than by a person"
            )

        lines.append(acted + ".")

    if head["awaiting_approval"]:
        lines.append(
            f"{_plural(head['awaiting_approval'], 'action')} "
            f"{'is' if head['awaiting_approval'] == 1 else 'are'} waiting for "
            "someone to approve or reject it. Until that happens, the step does "
            "not run."
        )

    if head["still_open"]:
        lines.append(
            f"{_plural(head['still_open'], 'alert')} from this period "
            f"{'remains' if head['still_open'] == 1 else 'remain'} open. They are "
            "listed below, most serious first."
        )
    else:
        lines.append("Every alert raised in this period has been closed.")

    if head["median_hours_to_close"] is not None:
        lines.append(
            "Incidents closed in this period took a typical "
            f"{head['median_hours_to_close']} hours from being raised to being "
            "resolved."
        )

    return lines


def alert_detail(
    db: Session, tenant_id: int, start: datetime, end: datetime
) -> dict[str, Any]:
    """Every alert and incident in the period, as a working record."""

    alerts = _alerts_in(db, tenant_id, start, end)
    incidents = _incidents_in(db, tenant_id, start, end)
    owners = _user_names(
        db, tenant_id, {i.assigned_to for i in incidents if i.assigned_to}
    )

    return {
        "alerts": [
            {
                "id": alert.id,
                "detected_at": _aware(alert.detected_at),
                "severity": alert.severity,
                "severity_label": SEVERITY_NAMES.get(alert.severity, str(alert.severity)),
                "title": alert.title,
                "rule": alert.rule_name or alert.alert_type,
                "source": alert.source,
                "status": alert.status,
            }
            for alert in alerts
        ],
        "incidents": [
            {
                "id": incident.id,
                "created_at": _aware(incident.created_at),
                "severity": incident.severity,
                "severity_label": SEVERITY_NAMES.get(
                    incident.severity, str(incident.severity)
                ),
                "title": incident.title,
                "status": incident.status,
                "priority": incident.priority,
                "assigned_to": owners.get(incident.assigned_to or 0),
                "resolution": incident.resolution,
                "hours_to_resolve": _hours_between(
                    incident.resolved_at or incident.closed_at, incident.created_at
                ),
            }
            for incident in incidents
        ],
    }


def response_record(
    db: Session, tenant_id: int, start: datetime, end: datetime
) -> dict[str, Any]:
    """
    What SEER did, who allowed it, and how it ended.

    This is the part an auditor asks for, so nothing is summarised away:
    rejected and failed actions are listed alongside the ones that worked.
    """

    responses = _responses_in(db, tenant_id, start, end)
    people = _user_names(
        db,
        tenant_id,
        {r.requested_by for r in responses if r.requested_by}
        | {r.approved_by for r in responses if r.approved_by},
    )

    runs = (
        db.query(PlaybookRun)
        .filter(
            PlaybookRun.tenant_id == tenant_id,
            PlaybookRun.started_at >= start,
            PlaybookRun.started_at <= end,
        )
        .order_by(PlaybookRun.started_at.desc())
        .all()
    )

    return {
        "actions": [
            {
                "id": action.id,
                "requested_at": _aware(action.requested_at),
                "action": action.action_name,
                "started_by": "Automatically by SEER"
                if action.source != "HUMAN"
                else people.get(action.requested_by or 0, "A person"),
                "approved_by": people.get(action.approved_by or 0),
                "status": action.status,
                "alert_id": action.alert_id,
                "error": action.error_message,
                "completed_at": _aware(action.completed_at),
            }
            for action in responses
        ],
        "playbook_runs": [
            {
                "id": run.id,
                "playbook_id": run.playbook_id,
                "started_at": _aware(run.started_at),
                "status": run.status,
                "subject": f"{run.subject_kind}: {run.subject_value}"
                if run.subject_value
                else None,
                "outcome": run.outcome,
                "steps": len(run.step_results or []),
            }
            for run in runs
        ],
        "totals": _counts_by([action.status for action in responses]),
    }


def coverage(db: Session, tenant_id: int, start: datetime, end: datetime) -> dict[str, Any]:
    """
    What SEER can see.

    A monitoring gap is the failure that hides every other failure, so
    silence is reported as prominently as activity.
    """

    now = datetime.now(timezone.utc)
    sources = (
        db.query(DataSource)
        .filter(DataSource.organization_id == tenant_id)
        .order_by(DataSource.name.asc())
        .all()
    )

    events_by_source = dict(
        db.query(Event.source, func.count(Event.id))
        .filter(
            Event.tenant_id == tenant_id,
            Event.timestamp >= start,
            Event.timestamp <= end,
        )
        .group_by(Event.source)
        .all()
    )

    rows = []

    for source in sources:
        last_seen = _aware(source.last_event_at) or _aware(source.last_heartbeat_at)
        silent = last_seen is None or (now - last_seen) > SILENT_AFTER

        rows.append(
            {
                "id": source.id,
                "name": source.name,
                "product": source.product,
                "hostname": source.hostname,
                "last_seen": last_seen,
                "events_in_period": int(events_by_source.get(source.name, 0)),
                "state": "Silent" if silent else "Reporting",
                "response_mode": source.response_mode,
            }
        )

    silent_rows = [row for row in rows if row["state"] == "Silent"]

    return {
        "sources": rows,
        "totals": {
            "registered": len(rows),
            "reporting": len(rows) - len(silent_rows),
            "silent": len(silent_rows),
            "events_in_period": int(sum(events_by_source.values())),
        },
        "silent": [row["name"] for row in silent_rows],
    }


def vulnerability_assessment(
    db: Session, tenant_id: int, start: datetime, end: datetime
) -> dict[str, Any]:
    """
    What is wrong and what to do about it.

    Open findings are not limited to the period: a vulnerability found
    two months ago and still unfixed is the most important thing on the
    page, not history. The period decides what counts as newly found and
    what counts as fixed during it.
    """

    targets = {
        target.id: target
        for target in db.query(VulnerabilityTarget)
        .filter(VulnerabilityTarget.tenant_id == tenant_id)
        .all()
    }

    rows = (
        db.query(VulnerabilityFinding)
        .filter(VulnerabilityFinding.tenant_id == tenant_id)
        .order_by(
            VulnerabilityFinding.risk_score.desc(),
            VulnerabilityFinding.severity.desc(),
            VulnerabilityFinding.first_seen_at.asc(),
        )
        .all()
    )

    def described(finding: VulnerabilityFinding) -> dict[str, Any]:
        target = targets.get(finding.target_id)

        return {
            "id": finding.id,
            "target": target.name if target else "Removed target",
            "target_kind": target.kind if target else "",
            "address": (target.url if target else "") or "",
            "title": finding.title,
            "severity": finding.severity,
            "severity_label": SEVERITY_NAMES.get(finding.severity, str(finding.severity)),
            "risk_score": finding.risk_score,
            "risk_band": finding.risk_band,
            "risk_reasons": finding.risk_reasons or [],
            "under_attack": finding.under_attack,
            "exploited_in_wild": finding.exploited_in_wild,
            "cve": finding.cve,
            "source": finding.source,
            "impact": finding.impact,
            "remediation": finding.remediation,
            "evidence": finding.evidence,
            "first_seen_at": _aware(finding.first_seen_at),
            "fixed_at": _aware(finding.fixed_at),
            "status": finding.status,
            "accepted_reason": finding.accepted_reason,
        }

    open_rows = [f for f in rows if f.status == "OPEN"]
    accepted_rows = [f for f in rows if f.status == "ACCEPTED"]
    fixed_in_period = [
        f
        for f in rows
        if f.status == "FIXED"
        and f.fixed_at is not None
        and start <= _aware(f.fixed_at) <= end
    ]
    new_in_period = [
        f for f in open_rows if start <= _aware(f.first_seen_at) <= end
    ]

    by_severity = {level: 0 for level in range(1, 6)}

    for finding in open_rows:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1

    # How long the oldest unfixed serious problems have been waiting, which
    # is the number that tends to move people.
    oldest = min((_aware(f.first_seen_at) for f in open_rows), default=None)

    return {
        "headline": {
            "open": len(open_rows),
            "critical_and_high": sum(1 for f in open_rows if f.severity >= 4),
            "new_in_period": len(new_in_period),
            "fixed_in_period": len(fixed_in_period),
            "accepted": len(accepted_rows),
            "with_cve": sum(1 for f in open_rows if f.cve),
            # The two counts that decide what gets done first.
            "under_attack": sum(1 for f in open_rows if f.under_attack),
            "exploited_in_wild": sum(1 for f in open_rows if f.exploited_in_wild),
            "urgent": sum(1 for f in open_rows if f.risk_band == "URGENT"),
            "targets": len(targets),
            "oldest_open_days": (end - oldest).days if oldest else None,
        },
        "by_severity": [
            {
                "severity": level,
                "label": SEVERITY_NAMES[level],
                "count": by_severity.get(level, 0),
            }
            for level in (5, 4, 3, 2, 1)
        ],
        "open": [described(f) for f in open_rows],
        # Pulled out separately: these are the ones that cannot wait for a
        # maintenance window.
        "under_attack": [described(f) for f in open_rows if f.under_attack],
        "fixed": [described(f) for f in fixed_in_period],
        "accepted": [described(f) for f in accepted_rows],
        "targets": [
            {
                "name": target.name,
                "kind": target.kind,
                "address": target.url or "",
                "last_scan_at": _aware(target.last_scan_at),
            }
            for target in targets.values()
        ],
    }


BUILDERS = {
    "security_summary": security_summary,
    "vulnerability_assessment": vulnerability_assessment,
    "alert_detail": alert_detail,
    "response_record": response_record,
    "coverage": coverage,
}


def build_report(
    db: Session,
    tenant_id: int,
    organization_name: str,
    report_type: str,
    period: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build one report and return it whole, ready to render or export."""

    if report_type not in BUILDERS:
        raise ReportError(
            f"Unknown report type. Choose one of: {', '.join(sorted(BUILDERS))}."
        )

    start, end, period_name = resolve_period(period, start, end, now=now)
    data = BUILDERS[report_type](db, tenant_id, start, end)

    labels = {
        "last_24_hours": "in the last 24 hours",
        "last_7_days": "over the last 7 days",
        "last_30_days": "over the last 30 days",
        "last_90_days": "over the last 90 days",
        "custom": "over the period covered by this report",
    }

    report = {
        "type": report_type,
        "title": REPORT_TYPES[report_type]["title"],
        "description": REPORT_TYPES[report_type]["description"],
        "organization": organization_name,
        "period": {
            "name": period_name,
            "start": start,
            "end": end,
            "label": labels[period_name],
        },
        "generated_at": now or datetime.now(timezone.utc),
        "data": data,
    }

    if report_type == "security_summary":
        report["narrative"] = _narrative(data, labels[period_name])

    return report


def csv_rows(report: dict[str, Any]) -> tuple[list[str], list[list[Any]]]:
    """
    Flatten a report into one table for export.

    A spreadsheet holds one table, so each report type contributes the
    table a person would actually want to sort and filter, rather than
    every table it contains.
    """

    kind = report["type"]
    data = report["data"]

    if kind == "security_summary":
        header = ["Severity", "Alerts raised"]
        rows = [[row["label"], row["count"]] for row in data["by_severity"]]
        return header, rows

    if kind == "alert_detail":
        header = ["Alert ID", "Detected", "Severity", "Title", "Rule", "Source", "Status"]
        rows = [
            [
                row["id"],
                row["detected_at"],
                row["severity_label"],
                row["title"],
                row["rule"],
                row["source"],
                row["status"],
            ]
            for row in data["alerts"]
        ]
        return header, rows

    if kind == "response_record":
        header = [
            "Action ID",
            "Requested",
            "Action",
            "Started by",
            "Approved by",
            "Status",
            "Alert",
            "Error",
        ]
        rows = [
            [
                row["id"],
                row["requested_at"],
                row["action"],
                row["started_by"],
                row["approved_by"] or "",
                row["status"],
                row["alert_id"] or "",
                row["error"] or "",
            ]
            for row in data["actions"]
        ]
        return header, rows

    if kind == "vulnerability_assessment":
        header = [
            "Priority",
            "Risk score",
            "Target",
            "Finding",
            "Severity",
            "Being attacked",
            "Known exploited",
            "CVE",
            "First seen",
            "Status",
            "How to fix",
        ]
        rows = [
            [
                row["risk_band"],
                row["risk_score"],
                row["target"],
                row["title"],
                row["severity_label"],
                "yes" if row["under_attack"] else "",
                "yes" if row["exploited_in_wild"] else "",
                row["cve"] or "",
                row["first_seen_at"],
                row["status"],
                row["remediation"].replace("\n", " "),
            ]
            for row in data["open"] + data["accepted"]
        ]
        return header, rows

    header = ["Name", "Product", "Hostname", "State", "Last seen", "Events in period"]
    rows = [
        [
            row["name"],
            row["product"],
            row["hostname"] or "",
            row["state"],
            row["last_seen"],
            row["events_in_period"],
        ]
        for row in data["sources"]
    ]
    return header, rows
