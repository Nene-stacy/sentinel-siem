"""Reports: period windows, what the figures say, and who may read them."""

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
from app.models.alert import Alert
from app.models.data_source import DataSource
from app.models.event import Event
from app.models.incident import Incident
from app.models.organization import Organization
from app.models.response_action import ResponseAction
from app.models.user import User
from app.services import reporting

PASSWORD = "Correct-Horse-Battery-9"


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

        for role in ("ORG_ADMIN", "ANALYST", "VIEWER"):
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

    def login(email):
        token = client.post(
            "/api/v1/auth/login",
            data={"username": email, "password": PASSWORD},
        ).json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    yield client, login, Session
    app.dependency_overrides.clear()


def add_alert(session, tenant_id=1, severity=4, days_ago=1, status="OPEN",
              rule="repeated_failed_logins", title="Repeated failed logins"):
    alert = Alert(
        tenant_id=tenant_id,
        alert_type="SENTINEL",
        source="sentinel",
        rule_name=rule,
        title=title,
        description="test",
        severity=severity,
        status=status,
        detected_at=datetime.now(timezone.utc) - timedelta(days=days_ago),
    )
    session.add(alert)
    session.commit()
    return alert


# --- the period window ---------------------------------------------------


def test_named_period_ends_now_so_todays_events_are_included():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    start, end, name = reporting.resolve_period("last_7_days", None, None, now=now)

    assert end == now
    assert start == now - timedelta(days=7)
    assert name == "last_7_days"


def test_explicit_dates_win_over_a_named_period():
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    end = datetime(2026, 11, 30, tzinfo=timezone.utc)
    got_start, got_end, name = reporting.resolve_period("last_7_days", start, end)

    assert (got_start, got_end, name) == (start, end, "custom")


def test_a_backwards_period_is_refused():
    start = datetime(2026, 11, 30, tzinfo=timezone.utc)
    end = datetime(2026, 11, 1, tzinfo=timezone.utc)

    with pytest.raises(reporting.ReportError):
        reporting.resolve_period(None, start, end)


def test_an_unknown_period_name_is_refused():
    with pytest.raises(reporting.ReportError):
        reporting.resolve_period("since_tuesday", None, None)


def test_alerts_outside_the_window_are_left_out(env):
    _, _, Session = env
    session = Session()
    add_alert(session, days_ago=2)
    add_alert(session, days_ago=40)

    report = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="security_summary",
        period="last_7_days",
    )

    assert report["data"]["headline"]["alerts"] == 1


# --- what the summary says -----------------------------------------------


def test_summary_counts_what_needs_a_person_and_what_is_still_open(env):
    _, _, Session = env
    session = Session()
    add_alert(session, severity=5, status="OPEN")
    add_alert(session, severity=3, status="CLOSED")
    add_alert(session, severity=1, status="OPEN")

    head = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="security_summary",
        period="last_7_days",
    )["data"]["headline"]

    assert head["alerts"] == 3
    # Severity 3 and above is what SEER puts in front of a person.
    assert head["needing_attention"] == 2
    assert head["still_open"] == 2


def test_summary_compares_against_the_period_before(env):
    _, _, Session = env
    session = Session()

    for _ in range(4):
        add_alert(session, days_ago=2)

    for _ in range(2):
        add_alert(session, days_ago=9)

    head = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="security_summary",
        period="last_7_days",
    )["data"]["headline"]

    assert head["previous_period_alerts"] == 2
    assert head["change_vs_previous"] == 2


def test_a_quiet_period_reads_as_reassurance_not_an_empty_page(env):
    _, _, Session = env
    session = Session()

    report = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="security_summary",
        period="last_7_days",
    )

    assert report["data"]["headline"]["alerts"] == 0
    assert report["narrative"]
    assert "no alerts" in report["narrative"][0]


def test_narrative_names_actions_waiting_on_a_person(env):
    _, _, Session = env
    session = Session()
    alert = add_alert(session)

    session.add(
        ResponseAction(
            tenant_id=1,
            alert_id=alert.id,
            action_name="block_ip",
            source="AUTOMATED",
            status="PENDING_APPROVAL",
            parameters={"ip": "45.33.32.156"},
            requested_at=datetime.now(timezone.utc),
        )
    )
    session.commit()

    report = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="security_summary",
        period="last_7_days",
    )

    assert report["data"]["headline"]["awaiting_approval"] == 1
    assert any("waiting for" in line for line in report["narrative"])


def test_open_items_are_listed_most_serious_first(env):
    _, _, Session = env
    session = Session()
    add_alert(session, severity=2, title="Low one")
    add_alert(session, severity=5, title="Critical one")
    add_alert(session, severity=4, title="High one")

    items = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="security_summary",
        period="last_7_days",
    )["data"]["open_items"]

    assert [item["severity"] for item in items] == [5, 4, 2]


def test_median_time_to_close_uses_resolved_incidents(env):
    _, _, Session = env
    session = Session()
    created = datetime.now(timezone.utc) - timedelta(days=1)

    session.add(
        Incident(
            tenant_id=1,
            title="Contained",
            description="x",
            severity=4,
            priority="HIGH",
            status="RESOLVED",
            created_at=created,
            updated_at=created,
            resolved_at=created + timedelta(hours=3),
        )
    )
    session.commit()

    head = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="security_summary",
        period="last_7_days",
    )["data"]["headline"]

    assert head["median_hours_to_close"] == 3.0


# --- the other report types ----------------------------------------------


def test_response_record_keeps_rejected_and_failed_actions(env):
    _, _, Session = env
    session = Session()
    alert = add_alert(session)
    now = datetime.now(timezone.utc)

    for status in ("SUCCEEDED", "REJECTED", "FAILED"):
        session.add(
            ResponseAction(
                tenant_id=1,
                alert_id=alert.id,
                action_name="block_ip",
                source="AUTOMATED",
                status=status,
                parameters={},
                requested_at=now,
            )
        )

    session.commit()

    data = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="response_record",
        period="last_7_days",
    )["data"]

    assert len(data["actions"]) == 3
    assert data["totals"] == {"SUCCEEDED": 1, "REJECTED": 1, "FAILED": 1}


def test_coverage_names_sources_that_went_quiet(env):
    _, _, Session = env
    session = Session()
    now = datetime.now(timezone.utc)

    session.add(
        DataSource(
            organization_id=1,
            name="Reception PC",
            product="seer-agent",
            source_type="endpoint",
            credential_id=1,
            last_event_at=now - timedelta(minutes=10),
        )
    )
    session.add(
        DataSource(
            organization_id=1,
            name="Warehouse PC",
            product="seer-agent",
            source_type="endpoint",
            # Each source owns its own credential, so the test gives them
            # different ones rather than tripping the unique constraint.
            credential_id=2,
            last_event_at=now - timedelta(days=3),
        )
    )
    session.commit()

    data = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="coverage",
        period="last_7_days",
    )["data"]

    assert data["totals"] == {
        "registered": 2,
        "reporting": 1,
        "silent": 1,
        "events_in_period": 0,
    }
    assert data["silent"] == ["Warehouse PC"]


def test_a_source_that_never_reported_counts_as_silent(env):
    _, _, Session = env
    session = Session()
    session.add(
        DataSource(
            organization_id=1,
            name="Never seen",
            product="seer-agent",
            source_type="endpoint",
            credential_id=3,
        )
    )
    session.commit()

    data = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="coverage",
        period="last_7_days",
    )["data"]

    assert data["silent"] == ["Never seen"]


def test_coverage_counts_events_in_the_period(env):
    _, _, Session = env
    session = Session()
    now = datetime.now(timezone.utc)

    session.add(
        DataSource(
            organization_id=1,
            name="windows",
            product="seer-agent",
            source_type="endpoint",
            credential_id=4,
            last_event_at=now,
        )
    )

    for days_ago in (1, 2, 40):
        session.add(
            Event(
                tenant_id=1,
                timestamp=now - timedelta(days=days_ago),
                source="windows",
                event_type="authentication_failure",
                severity=2,
            )
        )

    session.commit()

    data = reporting.build_report(
        db=session,
        tenant_id=1,
        organization_name="Org a",
        report_type="coverage",
        period="last_7_days",
    )["data"]

    assert data["totals"]["events_in_period"] == 2
    assert data["sources"][0]["events_in_period"] == 2


def test_an_unknown_report_type_is_refused(env):
    _, _, Session = env
    session = Session()

    with pytest.raises(reporting.ReportError):
        reporting.build_report(
            db=session,
            tenant_id=1,
            organization_name="Org a",
            report_type="everything",
            period="last_7_days",
        )


# --- the API -------------------------------------------------------------


def test_report_types_are_listed_for_the_page(env):
    client, login, _ = env
    response = client.get("/api/v1/reports/types", headers=login("analyst@a.test"))

    assert response.status_code == 200
    assert {item["type"] for item in response.json()} == {
        "security_summary",
        "alert_detail",
        "response_record",
        "vulnerability_assessment",
        "coverage",
    }


def test_a_report_only_covers_the_readers_own_organization(env):
    client, login, Session = env
    session = Session()
    add_alert(session, tenant_id=1, title="Org a alert")
    add_alert(session, tenant_id=2, title="Org b alert")
    add_alert(session, tenant_id=2, title="Another org b alert")

    body = client.get(
        "/api/v1/reports/alert_detail?period=last_7_days",
        headers=login("analyst@a.test"),
    ).json()

    titles = [row["title"] for row in body["data"]["alerts"]]
    assert titles == ["Org a alert"]


def test_a_viewer_may_read_reports(env):
    client, login, Session = env
    session = Session()
    add_alert(session)

    response = client.get(
        "/api/v1/reports/security_summary?period=last_7_days",
        headers=login("viewer@a.test"),
    )

    assert response.status_code == 200


def test_reports_are_refused_without_a_token(env):
    client, _, _ = env
    response = client.get("/api/v1/reports/security_summary")

    assert response.status_code == 401


def test_a_bad_period_is_a_clear_400_not_a_crash(env):
    client, login, _ = env
    response = client.get(
        "/api/v1/reports/security_summary?period=since_tuesday",
        headers=login("analyst@a.test"),
    )

    assert response.status_code == 400
    assert "last_7_days" in response.json()["detail"]


def test_csv_export_carries_the_period_and_the_rows(env):
    client, login, Session = env
    session = Session()
    add_alert(session, severity=5, title="Reverse shell on reception PC")

    response = client.get(
        "/api/v1/reports/alert_detail/export.csv?period=last_7_days",
        headers=login("analyst@a.test"),
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment; filename=" in response.headers["content-disposition"]

    text = response.text
    assert "Alert and incident detail" in text
    assert "Period" in text
    assert "Reverse shell on reception PC" in text


def test_csv_export_of_a_quiet_period_still_has_its_header(env):
    client, login, _ = env
    response = client.get(
        "/api/v1/reports/coverage/export.csv?period=last_7_days",
        headers=login("analyst@a.test"),
    )

    assert response.status_code == 200
    assert "Name,Product,Hostname,State" in response.text


# --- the vulnerability report --------------------------------------------


def test_vulnerability_report_leads_with_what_is_still_open(env):
    from app.models.vulnerability import VulnerabilityFinding, VulnerabilityTarget

    _, _, Session = env
    session = Session()
    now = datetime.now(timezone.utc)

    target = VulnerabilityTarget(
        tenant_id=1, kind="web", name="Company site", url="https://example.test"
    )
    session.add(target)
    session.flush()

    session.add(
        VulnerabilityFinding(
            tenant_id=1, target_id=target.id, finding_key="a", check="exposed_env",
            title="Environment file is readable", severity=5, impact="secrets",
            remediation="move it", cve=None, status="OPEN",
            first_seen_at=now - timedelta(days=10), last_seen_at=now,
        )
    )
    session.add(
        VulnerabilityFinding(
            tenant_id=1, target_id=target.id, finding_key="b", check="vulnerable_package",
            title="openssl has a known vulnerability", severity=4, impact="x",
            remediation="update", cve="CVE-2023-0464", status="FIXED",
            first_seen_at=now - timedelta(days=9), last_seen_at=now,
            fixed_at=now - timedelta(days=1),
        )
    )
    session.commit()

    report = reporting.build_report(
        db=session, tenant_id=1, organization_name="Org a",
        report_type="vulnerability_assessment", period="last_30_days",
    )
    head = report["data"]["headline"]

    assert head["open"] == 1
    assert head["critical_and_high"] == 1
    assert head["fixed_in_period"] == 1
    assert head["oldest_open_days"] >= 9
    assert report["data"]["open"][0]["remediation"] == "move it"


def test_vulnerability_report_only_shows_your_own_organizations_findings(env):
    from app.models.vulnerability import VulnerabilityFinding, VulnerabilityTarget

    _, _, Session = env
    session = Session()
    now = datetime.now(timezone.utc)

    for tenant in (1, 2):
        target = VulnerabilityTarget(
            tenant_id=tenant, kind="web", name=f"Site {tenant}", url=f"https://t{tenant}.test"
        )
        session.add(target)
        session.flush()
        session.add(
            VulnerabilityFinding(
                tenant_id=tenant, target_id=target.id, finding_key="k", check="c",
                title=f"Finding for {tenant}", severity=3, impact="i", remediation="r",
                status="OPEN", first_seen_at=now, last_seen_at=now,
            )
        )
    session.commit()

    report = reporting.build_report(
        db=session, tenant_id=1, organization_name="Org a",
        report_type="vulnerability_assessment", period="last_30_days",
    )

    assert [f["title"] for f in report["data"]["open"]] == ["Finding for 1"]


def test_vulnerability_csv_carries_the_fix_for_each_finding(env):
    from app.models.vulnerability import VulnerabilityFinding, VulnerabilityTarget

    client, login, Session = env
    session = Session()
    now = datetime.now(timezone.utc)
    target = VulnerabilityTarget(tenant_id=1, kind="web", name="Site", url="https://x.test")
    session.add(target)
    session.flush()
    session.add(
        VulnerabilityFinding(
            tenant_id=1, target_id=target.id, finding_key="a", check="c",
            title="Redis is reachable", severity=5, impact="i",
            remediation="bind 127.0.0.1\nrequirepass something", cve="CVE-2022-0543",
            status="OPEN", first_seen_at=now, last_seen_at=now,
        )
    )
    session.commit()

    response = client.get(
        "/api/v1/reports/vulnerability_assessment/export.csv?period=last_30_days",
        headers=login("analyst@a.test"),
    )

    assert response.status_code == 200
    assert "CVE-2022-0543" in response.text
    assert "bind 127.0.0.1" in response.text
