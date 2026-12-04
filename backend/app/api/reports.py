"""Reports over a period, as JSON for the page or CSV for a spreadsheet."""

import csv
import io
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.core.permissions import ANALYST, ORG_ADMIN, VIEWER, require_roles
from app.core.tenant import get_db
from app.models.organization import Organization
from app.models.user import User
from app.services import reporting


router = APIRouter(
    prefix="/api/v1/reports",
    tags=["Reports"],
)


def _organization_name(db: Session, tenant_id: int) -> str:
    organization = (
        db.query(Organization).filter(Organization.id == tenant_id).first()
    )

    return organization.name if organization else "Your organization"


def _build(
    db: Session,
    current_user: User,
    report_type: str,
    period: str | None,
    start: datetime | None,
    end: datetime | None,
) -> dict:
    try:
        return reporting.build_report(
            db=db,
            tenant_id=current_user.organization_id,
            organization_name=_organization_name(db, current_user.organization_id),
            report_type=report_type,
            period=period,
            start=start,
            end=end,
        )

    except reporting.ReportError as error:
        # The caller asked for something that does not exist or does not
        # make sense, rather than SEER failing: say which.
        raise HTTPException(status_code=400, detail=str(error)) from error


@router.get("/types")
def list_report_types(
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """What SEER can report on, for the page to offer."""

    return [
        {"type": key, **values} for key, values in reporting.REPORT_TYPES.items()
    ]


@router.get("/{report_type}")
def get_report(
    report_type: str,
    period: str | None = Query(
        default=None,
        description=(
            "last_24_hours, last_7_days, last_30_days or last_90_days. "
            "Ignored when start and end are both given."
        ),
    ),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """One report, covering one organization and one period."""

    return _build(db, current_user, report_type, period, start, end)


@router.get("/{report_type}/export.csv")
def export_report_csv(
    report_type: str,
    period: str | None = Query(default=None),
    start: datetime | None = Query(default=None),
    end: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN, ANALYST, VIEWER)),
):
    """The same report as a spreadsheet."""

    report = _build(db, current_user, report_type, period, start, end)
    header, rows = reporting.csv_rows(report)

    buffer = io.StringIO()
    writer = csv.writer(buffer)

    # Two lines of context before the table, so a file found on someone's
    # desktop months later still says what it covers.
    writer.writerow([report["title"], report["organization"]])
    writer.writerow(
        [
            "Period",
            report["period"]["start"].isoformat(),
            "to",
            report["period"]["end"].isoformat(),
        ]
    )
    writer.writerow([])
    writer.writerow(header)

    for row in rows:
        writer.writerow(
            [
                value.isoformat() if isinstance(value, datetime) else value
                for value in row
            ]
        )

    buffer.seek(0)
    stamp = report["period"]["end"].strftime("%Y-%m-%d")
    filename = f"seer-{report_type.replace('_', '-')}-{stamp}.csv"

    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
