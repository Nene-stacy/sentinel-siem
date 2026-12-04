"""Vulnerability assessment: what to check, and what checking it found."""

from datetime import datetime, timedelta, timezone

import logging
import threading

from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.permissions import ANALYST, ORG_ADMIN, VIEWER, require_roles
from app.core.tenant import get_db
from app.models.data_source import DataSource
from app.models.user import User
from app.models.vulnerability import (
    VulnerabilityFinding,
    VulnerabilityScan,
    VulnerabilityTarget,
)
from app.services.vulnerability import (
    classification,
    codescan,
    credentials,
    epss,
    exploited,
    management,
    network,
    ingest,
    risk,
    scanning,
    web,
)


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/vulnerabilities", tags=["Vulnerabilities"])

# "import" is made by uploading a scanner's report, never added by hand.
KINDS = ("web", "network", "device", "code")


class TargetIn(BaseModel):
    kind: str
    name: str = Field(min_length=1, max_length=120)
    # A URL for web, a hostname or IP for network.
    address: str | None = None
    data_source_id: int | None = None
    # Checking something you do not own is an attack, so the person adding
    # a target has to say the organization owns it. Recorded against them.
    i_own_this: bool = False
    # normal, important or critical. Moves this asset up the list of work
    # without touching anyone else's severity ratings.
    criticality: str = "normal"
    # Dynamic testing that sends crafted inputs into a running web target
    # to confirm SQL injection and cross-site scripting. Off by default;
    # web targets only; the owner turns it on knowing it is intrusive.
    active_testing: bool = False


class ActiveTestingIn(BaseModel):
    # The owner is confirming, a second time and per target, that they own
    # this system and accept that active testing sends live inputs to it.
    enabled: bool
    i_own_this: bool = False


class WebLoginIn(BaseModel):
    login_url: str = Field(min_length=1, max_length=2000)
    username: str = Field(default="", max_length=400)
    password: str = Field(min_length=1, max_length=400)
    username_field: str = Field(default="username", max_length=100)
    password_field: str = Field(default="password", max_length=100)
    logged_in_marker: str | None = Field(default=None, max_length=300)


class SshCredsIn(BaseModel):
    username: str = Field(min_length=1, max_length=200)
    password: str | None = Field(default=None, max_length=400)
    private_key: str | None = Field(default=None, max_length=20000)
    port: int = Field(default=22, ge=1, le=65535)


class CredentialsIn(BaseModel):
    # The owner confirms, again, that they own the asset: these credentials
    # let SEER act as a signed-in user or log into the host.
    i_own_this: bool = False
    # Pass a kind to set it; pass null to clear it. Omit to leave unchanged.
    web_login: WebLoginIn | None = None
    ssh: SshCredsIn | None = None
    clear_web_login: bool = False
    clear_ssh: bool = False


class CriticalityIn(BaseModel):
    criticality: str


class AcceptIn(BaseModel):
    reason: str = Field(min_length=3, max_length=500)
    # An acceptance with no end date is one nobody ever revisits.
    review_in_days: int | None = Field(default=90, ge=1, le=3650)


class FalsePositiveIn(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class ScheduleIn(BaseModel):
    auto_scan: bool
    interval_hours: int = Field(default=24, ge=1, le=720)
    # Hour of the day in UTC. Pin a nightly check to the quiet hours.
    hour_utc: int | None = Field(default=None, ge=0, le=23)


def _target_out(target: VulnerabilityTarget, open_count: int = 0) -> dict:
    return {
        "id": target.id,
        "kind": target.kind,
        "name": target.name,
        "address": target.url,
        "data_source_id": target.data_source_id,
        "criticality": target.criticality,
        "auto_scan": target.auto_scan,
        "scan_interval_hours": target.scan_interval_hours,
        "scan_hour_utc": target.scan_hour_utc,
        "enabled": target.enabled,
        "active_testing": target.active_testing,
        "credentials": credentials.summary(getattr(target, "auth_secrets", None)),
        "created_at": target.created_at,
        "last_scan_at": target.last_scan_at,
        "open_findings": open_count,
    }


def _finding_out(finding: VulnerabilityFinding) -> dict:
    return {
        "id": finding.id,
        "target_id": finding.target_id,
        "check": finding.check,
        "category": management.category(finding.check),
        "reference": classification.classify(finding.check, finding.details, finding.cve),
        "title": finding.title,
        "severity": finding.severity,
        "impact": finding.impact,
        "remediation": finding.remediation,
        "evidence": finding.evidence,
        "source": finding.source,
        "cve": finding.cve,
        "status": finding.status,
        "verifiable": finding.verifiable,
        "risk_score": finding.risk_score,
        "risk_band": finding.risk_band,
        "risk_reasons": finding.risk_reasons or [],
        "epss_score": finding.epss_score,
        "due_at": finding.due_at,
        "accepted_until": finding.accepted_until,
        "accepted_reason": finding.accepted_reason,
        "exploited_in_wild": finding.exploited_in_wild,
        "under_attack": finding.under_attack,
        "details": finding.details,
        "first_seen_at": finding.first_seen_at,
        "last_seen_at": finding.last_seen_at,
        "fixed_at": finding.fixed_at,
    }


@router.get("/targets")
def list_targets(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    targets = (
        db.query(VulnerabilityTarget)
        .filter(VulnerabilityTarget.tenant_id == current_user.organization_id)
        .order_by(VulnerabilityTarget.created_at.desc())
        .all()
    )

    counts = {}

    for target in targets:
        counts[target.id] = (
            db.query(VulnerabilityFinding)
            .filter(
                VulnerabilityFinding.target_id == target.id,
                VulnerabilityFinding.status == "OPEN",
            )
            .count()
        )

    return [_target_out(target, counts.get(target.id, 0)) for target in targets]


@router.post("/targets", status_code=201)
def add_target(
    payload: TargetIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    if payload.kind not in KINDS:
        raise HTTPException(status_code=400, detail=f"Kind must be one of: {', '.join(KINDS)}.")

    if not payload.i_own_this:
        raise HTTPException(
            status_code=400,
            detail=(
                "Confirm that your organization owns this system. Checking "
                "something you do not own is an attack, and in most countries "
                "an offence."
            ),
        )

    address = None
    data_source_id = None

    if payload.kind == "web":
        try:
            address = web.normalise_target(payload.address or "")
        except web.TargetRefused as refusal:
            raise HTTPException(status_code=400, detail=str(refusal)) from refusal

    elif payload.kind == "code":
        folder = (payload.address or "").strip()

        if not folder:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Give the folder the code is in, or upload a zip of the "
                    "repository instead."
                ),
            )

        if not folder.startswith("/"):
            raise HTTPException(
                status_code=400,
                detail=(
                    "Give the full path to the folder, starting with /. It has "
                    "to be a path SEER can see from inside its container."
                ),
            )

        address = codescan.PATH_PREFIX + folder.rstrip("/")

    elif payload.kind == "network":
        address = (payload.address or "").strip()

        if not address:
            raise HTTPException(status_code=400, detail="Give the address of the machine to check.")

        try:
            network.guard_host(address)
        except web.TargetRefused as refusal:
            raise HTTPException(status_code=400, detail=str(refusal)) from refusal

    else:
        source = (
            db.query(DataSource)
            .filter(
                DataSource.id == payload.data_source_id,
                DataSource.organization_id == current_user.organization_id,
            )
            .first()
        )

        if source is None:
            raise HTTPException(status_code=404, detail="That device is not registered with SEER.")

        data_source_id = source.id

    existing = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.tenant_id == current_user.organization_id,
            VulnerabilityTarget.kind == payload.kind,
            VulnerabilityTarget.url == address,
            VulnerabilityTarget.data_source_id == data_source_id,
        )
        .first()
    )

    if existing is not None:
        raise HTTPException(status_code=409, detail="SEER is already assessing that.")

    if payload.criticality not in ("normal", "important", "critical"):
        raise HTTPException(
            status_code=400,
            detail="Criticality must be normal, important or critical.",
        )

    target = VulnerabilityTarget(
        tenant_id=current_user.organization_id,
        kind=payload.kind,
        criticality=payload.criticality,
        name=payload.name.strip(),
        url=address,
        data_source_id=data_source_id,
        # Active testing is for running web targets only, and only when the
        # owner asked for it on a system they have just confirmed they own.
        active_testing=bool(payload.active_testing and payload.kind == "web"),
        authorized_by=current_user.id,
        authorized_at=datetime.now(timezone.utc),
    )

    db.add(target)
    db.commit()
    db.refresh(target)

    return _target_out(target)


@router.post("/code", status_code=201)
def upload_code(
    file: UploadFile = File(...),
    name: str = Form(...),
    criticality: str = Form("normal"),
    i_own_this: bool = Form(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """Take a zip of a repository, keep it, and read it for flaws."""

    if not i_own_this:
        raise HTTPException(
            status_code=400,
            detail=(
                "Confirm that your organization owns this code. Reading "
                "someone else's source without permission is not yours to do."
            ),
        )

    if criticality not in ("normal", "important", "critical"):
        raise HTTPException(status_code=400, detail="Criticality must be normal, important or critical.")

    label = (name or file.filename or "code").strip()

    try:
        stored = codescan.save_upload(file.file.read(), current_user.organization_id, label)
    except codescan.IntakeError as refusal:
        raise HTTPException(status_code=400, detail=str(refusal)) from refusal

    address = codescan.UPLOAD_PREFIX + stored

    target = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.tenant_id == current_user.organization_id,
            VulnerabilityTarget.kind == "code",
            VulnerabilityTarget.url == address,
        )
        .first()
    )

    if target is None:
        target = VulnerabilityTarget(
            tenant_id=current_user.organization_id,
            kind="code",
            criticality=criticality,
            name=label,
            url=address,
            authorized_by=current_user.id,
            authorized_at=datetime.now(timezone.utc),
        )
        db.add(target)
        db.commit()
        db.refresh(target)

    scan = scanning.run_scan(db, target, started_by=current_user.id)

    return {
        "target": _target_out(target),
        "scan": {
            "id": scan.id,
            "status": scan.status,
            "error": scan.error,
            "summary": scan.summary,
        },
    }


@router.get("/engines")
def external_engines(user: User = Depends(require_roles(VIEWER, ANALYST, ORG_ADMIN))):
    """Which optional external engines (Nmap, ZAP) SEER can use right now."""

    from app.services.vulnerability.external import engines_status

    return engines_status()


@router.get("/templates")
def template_status(user: User = Depends(require_roles(VIEWER, ANALYST, ORG_ADMIN))):
    """Which detection templates SEER is running, and how current they are."""

    from app.services.vulnerability.templates import store

    info = store.status()
    info["update_wait_seconds"] = store.seconds_until_update_allowed()
    return info


@router.post("/templates/update", status_code=202)
def template_update(user: User = Depends(require_roles(ORG_ADMIN))):
    """Download the latest community templates in the background."""

    from app.services.vulnerability.templates import store

    if store.status()["updating"]:
        raise HTTPException(status_code=409, detail="An update is already running.")

    wait = store.seconds_until_update_allowed()

    if wait:
        raise HTTPException(
            status_code=429,
            detail=f"Templates were updated a moment ago. Try again in {wait // 60 + 1} minutes.",
        )

    def work() -> None:
        try:
            store.update()
        except store.UpdateError:
            pass  # recorded in the status for the page to show

    threading.Thread(target=work, name="seer-template-update", daemon=True).start()
    return {"started": True}


@router.get("/import/formats")
def import_formats(
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    return {"formats": ingest.parsers_available()}


@router.post("/import", status_code=201)
async def import_report(
    file: UploadFile = File(...),
    name: str = Form(default=""),
    tool: str = Form(default=""),
    criticality: str = Form(default="normal"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """
    Bring in the report another scanner produced.

    This works with nothing but the file: no key for the scanner, no route
    to it, no licence for any integration. The findings join SEER's own
    and are scored against what is actually being attacked.
    """

    if criticality not in ("normal", "important", "critical"):
        raise HTTPException(status_code=400, detail="Criticality must be normal, important or critical.")

    raw = await file.read(ingest.common.MAX_REPORT_BYTES + 1)

    try:
        report = ingest.detect_and_parse(raw, hint=tool or None)
    except ingest.UnknownReport as unknown:
        raise HTTPException(status_code=400, detail=str(unknown)) from unknown
    except Exception as error:
        # A file that claims to be a report and is not valid is a user
        # problem, not a server fault.
        raise HTTPException(
            status_code=400,
            detail=f"That file could not be read as a {tool or 'scanner'} report.",
        ) from error

    label = (name or "").strip() or f"{report.tool.title()} report"
    address = f"import:{report.tool}:{label}".lower()[:500]

    target = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.tenant_id == current_user.organization_id,
            VulnerabilityTarget.kind == "import",
            VulnerabilityTarget.url == address,
        )
        .first()
    )

    if target is None:
        target = VulnerabilityTarget(
            tenant_id=current_user.organization_id,
            kind="import",
            name=label[:120],
            url=address,
            criticality=criticality,
            authorized_by=current_user.id,
            authorized_at=datetime.now(timezone.utc),
        )
        db.add(target)
        db.commit()
        db.refresh(target)

    scan = scanning.record_import(
        db, target, report, file.filename or "report", started_by=current_user.id
    )

    return {
        "target": _target_out(target, len(report.findings)),
        "tool": report.tool,
        "imported": len(report.findings),
        "summary": scan.summary,
    }


@router.delete("/targets/{target_id}", status_code=204)
def remove_target(
    target_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    target = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.id == target_id,
            VulnerabilityTarget.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if target is None:
        raise HTTPException(status_code=404, detail="Target not found.")

    db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.target_id == target.id
    ).delete(synchronize_session=False)
    db.query(VulnerabilityScan).filter(
        VulnerabilityScan.target_id == target.id
    ).delete(synchronize_session=False)
    db.delete(target)
    db.commit()


def _scan_out(scan) -> dict:
    return {
        "id": scan.id,
        "target_id": scan.target_id,
        "status": scan.status,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "error": scan.error,
        "summary": scan.summary,
    }


def _scan_in_background(scan_id: int, target_id: int) -> None:
    """Finish a scan on its own thread and its own database session."""

    from app.core.database import SessionLocal

    db = SessionLocal()

    try:
        target = db.get(VulnerabilityTarget, target_id)
        scan = db.get(VulnerabilityScan, scan_id)

        if target is not None and scan is not None:
            scanning.finish_scan(db, target, scan)
    except Exception:
        logger.exception("Background assessment %s failed", scan_id)
    finally:
        db.close()


@router.post("/targets/{target_id}/scan")
def scan_target(
    target_id: int,
    background: bool = False,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST)),
):
    """
    Assess one target.

    By default the request waits and returns the finished scan. With
    background=true it returns at once (202) with the scan still RUNNING and
    the work continues on its own thread, so several targets can be
    assessed at the same time and a long scan does not hold a connection.
    Asking again for a target already being assessed joins that scan.
    """

    target = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.id == target_id,
            VulnerabilityTarget.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if target is None:
        raise HTTPException(status_code=404, detail="Target not found.")

    if not background:
        return _scan_out(scanning.run_scan(db, target, started_by=current_user.id))

    scan, started = scanning.begin_scan(db, target, started_by=current_user.id)

    if started:
        threading.Thread(
            target=_scan_in_background,
            args=(scan.id, target.id),
            name=f"seer-scan-{scan.id}",
            daemon=True,
        ).start()

    return JSONResponse(status_code=202, content=jsonable_encoder(_scan_out(scan)))


@router.patch("/targets/{target_id}/active-testing")
def set_active_testing(
    target_id: int,
    payload: ActiveTestingIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """
    Turn dynamic (active) testing on or off for a web target.

    Active testing sends crafted inputs into the running application to
    confirm SQL injection and cross-site scripting. It changes what the
    app receives, so turning it on asks the owner to confirm ownership
    again, and it is refused on anything that is not a web target.
    """

    target = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.id == target_id,
            VulnerabilityTarget.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if target is None:
        raise HTTPException(status_code=404, detail="Target not found.")

    if payload.enabled:
        if target.kind != "web":
            raise HTTPException(
                status_code=400,
                detail=(
                    "Active testing runs against running web targets. For a "
                    "network host, SEER checks its services; for code, it reads "
                    "the source."
                ),
            )

        if not payload.i_own_this:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Active testing sends live inputs to this system. Confirm "
                    "your organization owns it before turning it on."
                ),
            )

    target.active_testing = payload.enabled
    db.commit()
    db.refresh(target)

    return _target_out(target)


@router.put("/targets/{target_id}/credentials")
def set_credentials(
    target_id: int,
    payload: CredentialsIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """
    Store the credentials SEER scans this target with: a web login (so it
    tests the signed-in surface) or SSH access (so it reads the host's
    installed packages). Secrets are encrypted and never returned.
    """

    target = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.id == target_id,
            VulnerabilityTarget.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if target is None:
        raise HTTPException(status_code=404, detail="Target not found.")

    setting = payload.web_login or payload.ssh

    if setting and not payload.i_own_this:
        raise HTTPException(
            status_code=400,
            detail=(
                "These credentials let SEER act as a signed-in user or log into "
                "the host. Confirm your organization owns this system first."
            ),
        )

    blob = target.auth_secrets

    if payload.clear_web_login:
        blob = credentials.merge(blob, "web_login", None)

    if payload.clear_ssh:
        blob = credentials.merge(blob, "ssh", None)

    if payload.web_login is not None:
        blob = credentials.merge(blob, "web_login", payload.web_login.model_dump())

    if payload.ssh is not None:
        blob = credentials.merge(blob, "ssh", payload.ssh.model_dump(exclude_none=True))

    target.auth_secrets = blob
    db.commit()
    db.refresh(target)

    return _target_out(target)


@router.patch("/targets/{target_id}/criticality")
def set_criticality(
    target_id: int,
    payload: CriticalityIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """
    Say how much this asset matters.

    Rescoring runs immediately: the point of saying a server is critical
    is to see its findings move up the list now, not after the next scan.
    """

    if payload.criticality not in ("normal", "important", "critical"):
        raise HTTPException(
            status_code=400,
            detail="Criticality must be normal, important or critical.",
        )

    target = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.id == target_id,
            VulnerabilityTarget.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if target is None:
        raise HTTPException(status_code=404, detail="Target not found.")

    target.criticality = payload.criticality
    db.commit()

    risk.rescore_target(db, target)

    return _target_out(target)


@router.get("/findings")
def list_findings(
    status: str = Query(default="OPEN"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    query = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.tenant_id == current_user.organization_id
    )

    if status != "ALL":
        query = query.filter(VulnerabilityFinding.status == status)

    findings = query.order_by(
        VulnerabilityFinding.risk_score.desc(),
        VulnerabilityFinding.severity.desc(),
        VulnerabilityFinding.first_seen_at.asc(),
    ).all()

    return [_finding_out(finding) for finding in findings]


@router.post("/findings/{finding_id}/accept")
def accept_finding(
    finding_id: int,
    payload: AcceptIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """
    Decide to live with a finding.

    Kept rather than deleted: an accepted risk with a reason and a name
    against it is exactly what an auditor asks for later.
    """

    finding = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.id == finding_id,
            VulnerabilityFinding.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")

    finding.status = "ACCEPTED"
    finding.accepted_reason = payload.reason.strip()
    finding.accepted_by = current_user.id
    finding.accepted_until = (
        datetime.now(timezone.utc) + timedelta(days=payload.review_in_days)
        if payload.review_in_days
        else None
    )
    db.commit()

    return _finding_out(finding)


@router.post("/findings/{finding_id}/false-positive")
def mark_false_positive(
    finding_id: int,
    payload: FalsePositiveIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST)),
):
    """
    Say SEER got this one wrong.

    Kept apart from accepting a risk: that is a decision to live with a
    real problem, this is a defect in the check. Keeping them in one
    bucket loses the ability to tell either story.
    """

    finding = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.id == finding_id,
            VulnerabilityFinding.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")

    finding.status = "FALSE_POSITIVE"
    finding.accepted_reason = payload.reason.strip()
    finding.accepted_by = current_user.id
    db.commit()

    return _finding_out(finding)


@router.patch("/targets/{target_id}/schedule")
def set_schedule(
    target_id: int,
    payload: ScheduleIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """Check this target again on a schedule rather than only on request."""

    target = (
        db.query(VulnerabilityTarget)
        .filter(
            VulnerabilityTarget.id == target_id,
            VulnerabilityTarget.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if target is None:
        raise HTTPException(status_code=404, detail="Target not found.")

    target.auto_scan = payload.auto_scan
    target.scan_interval_hours = payload.interval_hours
    target.scan_hour_utc = payload.hour_utc
    db.commit()

    return _target_out(target)


@router.get("/remediation")
def remediation(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """The list of actions that would clear the findings, worst first."""

    return management.remediation_groups(db, current_user.organization_id)


@router.get("/hardening")
def hardening(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """Best-practice advice: worth doing, but not vulnerabilities."""

    return management.remediation_groups(
        db, current_user.organization_id, hardening=True
    )


@router.get("/unassessed")
def unassessed(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """Machines SEER sees in the logs that nobody has asked it to check."""

    return management.unassessed_assets(db, current_user.organization_id)


@router.get("/posture")
def posture(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """A one-glance answer to "how are we doing, and what is on fire"."""

    rows = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.tenant_id == current_user.organization_id,
            VulnerabilityFinding.status == "OPEN",
        )
        .all()
    )

    bands = {"URGENT": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for finding in rows:
        if management.is_hardening(finding.check):
            continue

        bands[finding.risk_band] = bands.get(finding.risk_band, 0) + 1

    now = datetime.now(timezone.utc)
    measured = management.metrics(
        db, current_user.organization_id, now - timedelta(days=30), now
    )

    return {
        "open": len(rows),
        "by_band": bands,
        "under_attack": sum(1 for finding in rows if finding.under_attack),
        "exploited_in_wild": sum(1 for finding in rows if finding.exploited_in_wild),
        "metrics": measured,
        "epss_note": epss.unavailable_reason(),
        # Said plainly when CISA's catalogue could not be reached, because
        # the ordering is weaker without it and the reader should know.
        "catalogue_note": exploited.unavailable_reason(),
    }


@router.get("/scans")
def list_scans(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    scans = (
        db.query(VulnerabilityScan)
        .filter(VulnerabilityScan.tenant_id == current_user.organization_id)
        .order_by(VulnerabilityScan.started_at.desc())
        .limit(50)
        .all()
    )

    return [
        {
            "id": scan.id,
            "target_id": scan.target_id,
            "status": scan.status,
            "started_at": scan.started_at,
            "finished_at": scan.finished_at,
            "error": scan.error,
            "summary": scan.summary,
        }
        for scan in scans
    ]
