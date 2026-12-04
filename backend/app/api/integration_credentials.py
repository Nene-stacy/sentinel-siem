
"""API endpoints for managing external integration credentials."""

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Header,
    HTTPException,
    status,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.permissions import ORG_ADMIN, require_roles
from app.core.tenant import get_db
from app.models.alert import Alert
from app.models.event import Event
from app.models.user import User
from app.schemas.integration_credential import (
    IntegrationCredentialCreate,
    IntegrationCredentialCreated,
    IntegrationCredentialRead,
)
from app.models.integration_credential import IntegrationCredential
from app.services.audit import record_audit
from app.schemas.alert import AlertResponse
from app.schemas.wazuh import WazuhAlertPayload
from app.services.data_sources import (
    get_source_for_credential,
    record_delivery,
)
from app.services.automated_response import (
    run_automated_responses_in_background,
)
from app.services.integration_credentials import (
    create_integration_credential,
    verify_integration_credential,
)


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/integrations",
    tags=["Integrations"],
)


@router.post(
    "/credentials",
    response_model=IntegrationCredentialCreated,
    status_code=status.HTTP_201_CREATED,
)
def create_credential(
    payload: IntegrationCredentialCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """
    Create an organization-scoped credential for an integration.

    The organization ID comes from the authenticated administrator.
    The raw API key is returned only when it is created.
    """

    try:
        credential, raw_key = create_integration_credential(
            db=db,
            organization_id=current_user.organization_id,
            name=payload.name,
            provider=payload.provider,
        )
    except IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "A credential with this name already exists "
                "for your organization, or a key-prefix collision occurred."
            ),
        ) from exc

    logger.info(
        "Integration credential created: credential_id=%s "
        "organization_id=%s provider=%s",
        credential.id,
        credential.organization_id,
        credential.provider,
    )

    return IntegrationCredentialCreated(
        id=credential.id,
        organization_id=credential.organization_id,
        name=credential.name,
        provider=credential.provider,
        key_prefix=credential.key_prefix,
        api_key=raw_key,
        is_active=credential.is_active,
        created_at=credential.created_at,
    )


# ---------------------------------------------------------
# WAZUH NORMALIZATION HELPERS
# ---------------------------------------------------------


def map_wazuh_severity(level: int) -> int:
    """Map Wazuh rule levels (0–16) to SEER severity (1–5)."""

    if level <= 3:
        return 1
    if level <= 6:
        return 2
    if level <= 9:
        return 3
    if level <= 12:
        return 4

    return 5


def _get_wazuh_data_value(
    data: dict[str, Any] | None,
    keys: tuple[str, ...],
) -> str | None:
    """Extract a useful value from common Wazuh data fields."""

    if not data:
        return None

    containers = [data]

    win_data = data.get("win")

    if isinstance(win_data, dict):
        containers.append(win_data)

        event_data = win_data.get("eventdata")

        if isinstance(event_data, dict):
            containers.append(event_data)

    for container in containers:
        for key in keys:
            value = container.get(key)

            if value is not None and str(value).strip():
                return str(value).strip()

    return None


def _get_wazuh_int(
    data: dict[str, Any] | None,
    keys: tuple[str, ...],
) -> int | None:
    """Extract an integer such as a network port from Wazuh data."""

    value = _get_wazuh_data_value(data, keys)

    if value is None:
        return None

    try:
        number = int(value)
    except (TypeError, ValueError):
        return None

    if not 0 <= number <= 65535:
        return None

    return number


def _get_wazuh_string_list(value: Any) -> list[str]:
    """Normalize Wazuh MITRE values into a list of strings."""

    if value is None:
        return []

    if isinstance(value, list):
        return [
            str(item).strip()
            for item in value
            if item is not None and str(item).strip()
        ]

    if isinstance(value, str) and value.strip():
        return [value.strip()]

    return []


def _classify_wazuh_event(
    payload: WazuhAlertPayload,
) -> str:
    """
    Map recognizable Wazuh authentication activity to SEER event types.

    Windows Security Event IDs are checked first because they provide
    reliable indications of successful or failed logons.
    """

    data = payload.data or {}

    # Check Windows Security Event IDs first.
    win_data = data.get("win")

    if isinstance(win_data, dict):
        system_data = win_data.get("system")

        if isinstance(system_data, dict):
            event_id = str(
                system_data.get("eventID", "")
            ).strip()

            if event_id == "4625":
                return "authentication_failure"

            if event_id == "4624":
                return "authentication_success"

    extra = payload.rule.model_extra or {}
    raw_groups = extra.get("groups", [])

    if isinstance(raw_groups, str):
        groups = [raw_groups.lower()]
    elif isinstance(raw_groups, list):
        groups = [
            str(group).lower()
            for group in raw_groups
        ]
    else:
        groups = []

    failure_group_markers = (
        "authentication_failed",
        "authentication_failure",
        "auth_failure",
        "failed_login",
        "login_failed",
    )

    success_group_markers = (
        "authentication_success",
        "authentication_succeeded",
        "auth_success",
        "successful_login",
        "login_success",
    )

    if any(
        marker in group
        for group in groups
        for marker in failure_group_markers
    ):
        return "authentication_failure"

    if any(
        marker in group
        for group in groups
        for marker in success_group_markers
    ):
        return "authentication_success"

    searchable_text = (
        f"{payload.rule.description} "
        f"{payload.full_log or ''}"
    ).lower()

    failure_phrases = (
        "authentication failure",
        "authentication failed",
        "failed password",
        "failed login",
        "login failed",
        "logon failure",
        "logon failed",
        "invalid user",
        "invalid credentials",
    )

    success_phrases = (
        "authentication succeeded",
        "successful login",
        "accepted password",
        "login successful",
        "logon successful",
        "session opened for user",
    )

    if any(
        phrase in searchable_text
        for phrase in failure_phrases
    ):
        return "authentication_failure"

    if any(
        phrase in searchable_text
        for phrase in success_phrases
    ):
        return "authentication_success"

    return "wazuh_alert"


@router.get(
    "/credentials",
    response_model=list[IntegrationCredentialRead],
)
def list_credentials(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """List this organization's ingestion keys (never the keys themselves)."""

    return (
        db.query(IntegrationCredential)
        .filter(
            IntegrationCredential.organization_id
            == current_user.organization_id
        )
        .order_by(IntegrationCredential.created_at.desc())
        .all()
    )


@router.post(
    "/credentials/{credential_id}/revoke",
    response_model=IntegrationCredentialRead,
)
def revoke_credential(
    credential_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(ORG_ADMIN)),
):
    """Stop a key from sending data. This cannot be undone."""

    credential = (
        db.query(IntegrationCredential)
        .filter(
            IntegrationCredential.id == credential_id,
            IntegrationCredential.organization_id
            == current_user.organization_id,
        )
        .first()
    )

    if credential is None:
        raise HTTPException(status_code=404, detail="Credential not found")

    credential.is_active = False

    record_audit(
        db=db,
        tenant_id=current_user.organization_id,
        actor_user_id=current_user.id,
        action="INTEGRATION_CREDENTIAL_REVOKED",
        target_type="integration_credential",
        target_id=str(credential.id),
        details={"name": credential.name, "provider": credential.provider},
    )

    db.commit()
    db.refresh(credential)

    return credential


# ---------------------------------------------------------
# WAZUH ALERT INGESTION
# ---------------------------------------------------------


@router.post(
    "/wazuh/alerts",
    response_model=AlertResponse,
    status_code=status.HTTP_200_OK,
)
def ingest_wazuh_alert(
    payload: WazuhAlertPayload,
    background_tasks: BackgroundTasks,
    x_seer_api_key: str | None = Header(
        default=None,
        alias="X-SEER-API-Key",
    ),
    db: Session = Depends(get_db),
):
    """
    Accept a Wazuh alert, normalize it into a SEER event,
    and store a linked alert for the correct organization.
    """

    # 1. Validate the integration API key.
    if not x_seer_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing integration API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    credential = verify_integration_credential(
        db=db,
        raw_key=x_seer_api_key,
        provider="wazuh",
    )

    if credential is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or inactive integration API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    organization_id = credential.organization_id

    # 2. Generate a tenant-scoped deduplication key.
    external_id_hash = hashlib.sha256(
        payload.id.encode("utf-8")
    ).hexdigest()

    deduplication_key = (
        f"wazuh:credential-{credential.id}:{external_id_hash}"
    )

    existing = (
        db.query(Alert)
        .filter(
            Alert.tenant_id == organization_id,
            Alert.source == "wazuh",
            Alert.deduplication_key == deduplication_key,
        )
        .first()
    )

    # A retry must not create a second event or alert.
    if existing is not None:
        return existing

    # 3. Normalize the timestamp.
    detected_at = payload.timestamp or datetime.now(timezone.utc)

    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)
    else:
        detected_at = detected_at.astimezone(timezone.utc)

    # 4. Prepare the original Wazuh data.
    event_type = _classify_wazuh_event(payload)
    data = payload.data or {}

    # 5. Extract Windows event sections.
    win_data = data.get("win")

    if not isinstance(win_data, dict):
        win_data = {}

    system_data = win_data.get("system")

    if not isinstance(system_data, dict):
        system_data = {}

    event_data = win_data.get("eventdata")

    if not isinstance(event_data, dict):
        event_data = {}

    # 6. Extract network information.
    source_ip = _get_wazuh_data_value(
        data,
        ("srcip", "src_ip", "source_ip", "ipAddress"),
    )

    destination_ip = _get_wazuh_data_value(
        data,
        ("dstip", "dst_ip", "destination_ip"),
    )

    source_port = _get_wazuh_int(
        data,
        ("srcport", "src_port", "source_port", "ipPort"),
    )

    destination_port = _get_wazuh_int(
        data,
        ("dstport", "dst_port", "destination_port"),
    )

    network_protocol = _get_wazuh_data_value(
        data,
        ("protocol", "transport", "network_protocol"),
    )

    # 7. Extract user and endpoint information.
    username = _get_wazuh_data_value(
        data,
        (
            "srcuser",
            "dstuser",
            "username",
            "user",
            "user_name",
            "targetUserName",
            "TargetUserName",
            "subjectUserName",
            "SubjectUserName",
        ),
    )

    hostname = (
        system_data.get("computer")
        or (payload.agent.name if payload.agent else None)
    )

    agent_id = payload.agent.id if payload.agent else None
    agent_name = payload.agent.name if payload.agent else None
    agent_ip = payload.agent.ip if payload.agent else None

    # 8. Extract Windows authentication information.
    windows_event_id = system_data.get("eventID")

    logon_type = _get_wazuh_data_value(
        data,
        ("logonType", "logon_type"),
    )

    authentication_package = _get_wazuh_data_value(
        data,
        (
            "authenticationPackageName",
            "authentication_package",
            "authPackage",
        ),
    )

    failure_reason = _get_wazuh_data_value(
        data,
        ("failureReason", "failure_reason"),
    )

    status_value = _get_wazuh_data_value(
        data,
        ("status", "Status"),
    )

    sub_status = _get_wazuh_data_value(
        data,
        ("subStatus", "sub_status"),
    )

    event_status = status_value

    if sub_status:
        event_status = (
            f"{status_value or 'unknown'}; "
            f"sub_status={sub_status}"
        )

    # 9. Extract process information.
    process_name = _get_wazuh_data_value(
        data,
        ("processName", "process_name", "image", "process"),
    )

    process_id = _get_wazuh_data_value(
        data,
        ("processId", "processID", "process_id", "pid"),
    )

    process_command_line = _get_wazuh_data_value(
        data,
        ("commandLine", "command_line", "processCommandLine"),
    )

    # 10. Extract Wazuh rule and MITRE information.
    rule_extra = payload.rule.model_extra or {}

    mitre_data = rule_extra.get("mitre", {})

    if not isinstance(mitre_data, dict):
        mitre_data = {}

    mitre_tactics = _get_wazuh_string_list(
        mitre_data.get("tactic") or mitre_data.get("tactics")
    )

    mitre_techniques = _get_wazuh_string_list(
        mitre_data.get("technique") or mitre_data.get("techniques")
    )

    rule_groups = _get_wazuh_string_list(
        rule_extra.get("groups")
    )

    # 11. Determine SEER severity and authentication outcome.
    severity = map_wazuh_severity(payload.rule.level)

    message = (
        payload.full_log or payload.rule.description
    )[:4000]

    action = None
    outcome = None

    if event_type == "authentication_failure":
        action = "logon"
        outcome = "failure"

    elif event_type == "authentication_success":
        action = "logon"
        outcome = "success"

    # 12. Preserve the complete original Wazuh payload.
    raw_data = payload.model_dump(mode="json")

    event_metadata = {
        "wazuh_location": payload.location,
        "manager": payload.manager,
        "decoder": payload.decoder,
        "rule_groups": rule_groups,
    }

    # The registered Wazuh manager, if this key belongs to one.
    registered_source = get_source_for_credential(db, credential.id)

    # 13. Create the normalized SEER event.
    event = Event(
        data_source_id=registered_source.id if registered_source else None,
        tenant_id=organization_id,
        timestamp=detected_at,
        source="wazuh",
        event_type=event_type,
        severity=severity,
        message=message,
        action=action,
        outcome=outcome,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        network_protocol=network_protocol,
        hostname=hostname,
        agent_id=agent_id,
        agent_name=agent_name,
        agent_ip=agent_ip,
        username=username,
        process_name=process_name,
        process_id=process_id,
        process_command_line=process_command_line,
        windows_event_id=(
            str(windows_event_id)
            if windows_event_id is not None
            else None
        ),
        logon_type=logon_type,
        authentication_package=authentication_package,
        failure_reason=failure_reason,
        event_status=event_status,
        rule_id=payload.rule.id,
        rule_name=payload.rule.description,
        mitre_tactics=mitre_tactics,
        mitre_techniques=mitre_techniques,
        raw_data=raw_data,
        event_metadata=event_metadata,
    )

    try:
        db.add(event)
        db.flush()

        # 14. Prepare the linked SOURCE alert.
        description_parts = [
            (
                f"Wazuh rule {payload.rule.id}, "
                f"level {payload.rule.level}: "
                f"{payload.rule.description}"
            ),
            f"Normalized event type: {event_type}",
        ]

        if payload.agent is not None:
            agent_details = []

            if payload.agent.name:
                agent_details.append(
                    f"name={payload.agent.name}"
                )

            if payload.agent.id:
                agent_details.append(
                    f"id={payload.agent.id}"
                )

            if payload.agent.ip:
                agent_details.append(
                    f"ip={payload.agent.ip}"
                )

            if agent_details:
                description_parts.append(
                    "Agent: " + ", ".join(agent_details)
                )

        if payload.location:
            description_parts.append(
                f"Wazuh location: {payload.location}"
            )

        if payload.full_log:
            description_parts.append(
                "Full log: " + payload.full_log[:4000]
            )

        alert = Alert(
            tenant_id=organization_id,
            event_id=event.id,
            alert_type="SOURCE",
            source="wazuh",
            source_alert_id=payload.id,
            deduplication_key=deduplication_key,
            rule_name=f"wazuh:{payload.rule.id}",
            title=payload.rule.description[:255],
            description="\n".join(description_parts),
            severity=severity,
            status="OPEN",
            detected_at=detected_at,
        )

        db.add(alert)
        db.commit()
        db.refresh(alert)

    except IntegrityError:
        db.rollback()

        # A concurrent delivery might have created this alert first.
        existing = (
            db.query(Alert)
            .filter(
                Alert.tenant_id == organization_id,
                Alert.source == "wazuh",
                Alert.deduplication_key == deduplication_key,
            )
            .first()
        )

        if existing is not None:
            return existing

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Could not store the Wazuh alert",
        )

    logger.info(
        "Wazuh alert ingested: alert_id=%s event_id=%s "
        "organization_id=%s event_type=%s",
        alert.id,
        event.id,
        organization_id,
        event_type,
    )

    # Update the device registry's health for this Wazuh manager.
    record_delivery(
        db,
        credential.id,
        1,
        f"{event_type} · {payload.rule.description}"[:500],
    )

    # 15. Evaluate the organization's response policies after the
    # response is sent, so Wazuh is never kept waiting on the AI
    # model or an external containment provider.
    background_tasks.add_task(
        run_automated_responses_in_background,
        alert.id,
        organization_id,
    )

    return alert
