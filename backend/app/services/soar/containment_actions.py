"""
Containment and communication handlers backed by external providers.

These handlers run only through execute_response_request, after the
Response Management workflow has approved the request. Targets were
validated when the request was created; they are validated again here
because protected networks or integrations may have changed since.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.services.soar.action_registry import action_registry
from app.services.soar.response_providers import response_providers
from app.services.soar.targets import (
    build_credentials,
    prepare_block_ip_parameters,
    prepare_notify_parameters,
    resolve_integration_config,
)

# Importing the providers registers them.
from app.services.soar import wazuh_provider  # noqa: F401
from app.services.soar import webhook_provider  # noqa: F401


class ProviderActionFailed(RuntimeError):
    """Raised so Response Management records the action as FAILED."""


def _block_ip_action(
    db: Session,
    alert: Alert,
    current_user,
    parameters: dict[str, Any],
) -> dict:
    prepared = prepare_block_ip_parameters(db, alert, parameters)

    config = resolve_integration_config(
        db,
        alert.tenant_id,
        "wazuh",
        prepared["integration_config_id"],
    )

    result = response_providers.get("wazuh").execute(
        "block_ip",
        {
            "ip": prepared["ip"],
            "agent_ids": prepared["agent_ids"],
            "command": prepared["command"],
        },
        build_credentials(config),
    )

    if not result.success:
        raise ProviderActionFailed(result.message)

    return {
        "provider": result.provider,
        "message": result.message,
        "integration_config_id": config.id,
        **result.details,
    }


def _format_notification(alert: Alert, parameters: dict[str, Any]) -> str:
    custom = parameters.get("message")

    if custom:
        return str(custom)[:2000]

    return (
        f"[SEER] Severity {alert.severity} alert #{alert.id}: "
        f"{alert.title}\n"
        f"Rule: {alert.rule_name} | Source: {alert.source} | "
        f"Status: {alert.status}"
    )


def _notify_action(
    db: Session,
    alert: Alert,
    current_user,
    parameters: dict[str, Any],
) -> dict:
    prepared = prepare_notify_parameters(db, alert, parameters)

    config = resolve_integration_config(
        db,
        alert.tenant_id,
        "webhook",
        prepared["integration_config_id"],
    )

    result = response_providers.get("webhook").execute(
        "notify",
        {
            "text": _format_notification(alert, prepared),
            "context": {
                "alert_id": alert.id,
                "severity": alert.severity,
                "rule_name": alert.rule_name,
                "title": alert.title,
                "source": alert.source,
            },
        },
        build_credentials(config),
    )

    if not result.success:
        raise ProviderActionFailed(result.message)

    return {
        "provider": result.provider,
        "message": result.message,
        "integration_config_id": config.id,
        **result.details,
    }


action_registry.register("block_ip", _block_ip_action)
action_registry.register("notify", _notify_action)
