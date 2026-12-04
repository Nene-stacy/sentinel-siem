"""Work that runs after an ingestion request has been answered."""

import logging
from datetime import datetime, timezone

from app.services import automated_response
from app.services.detection import detect_configured_rules

logger = logging.getLogger(__name__)


def run_post_ingest(tenant_id: int, new_alert_ids: list[int]) -> None:
    """
    Respond to signal alerts, then run detection rules immediately
    instead of waiting for the next scheduled run, so brute force and
    scans are caught within seconds of the logs arriving.
    """

    for alert_id in new_alert_ids:
        automated_response.run_automated_responses_in_background(
            alert_id,
            tenant_id,
        )

    db = automated_response.automation_session_factory()

    try:
        # Detection rules call evaluate_automated_responses themselves.
        detect_configured_rules(
            db=db,
            tenant_id=tenant_id,
            now=datetime.now(timezone.utc),
        )
    except Exception:
        db.rollback()
        logger.exception("Post-ingest detection failed for organization %s", tenant_id)
    finally:
        db.close()
