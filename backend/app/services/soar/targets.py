"""
Resolve and validate the target of a response action.

Targets are resolved when a response is *requested*, not when it
executes, so an approver sees exactly which IP and which agents
will be affected before approving.
"""

import ipaddress
import os
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.event import Event
from app.models.integration_config import IntegrationConfig
from app.services.integration_config_service import (
    UnsafeIntegrationTarget,
    assert_safe_outbound_host,
    get_integration_secret,
)
from app.services.soar.wazuh_provider import (
    ALLOWED_BLOCK_COMMANDS,
    DEFAULT_BLOCK_COMMAND,
)


# Which integration provider carries out each action.
ACTION_PROVIDERS = {
    "block_ip": "wazuh",
    "notify": "webhook",
}

MAX_AGENT_IDS = 50


def _unprocessable(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail=detail,
    )


# ---------------------------------------------------------
# IP safety
# ---------------------------------------------------------


def _protected_networks() -> list[ipaddress._BaseNetwork]:
    """
    Networks SEER must never block, from SEER_PROTECTED_NETWORKS.

    Example: SEER_PROTECTED_NETWORKS=10.0.0.0/24,192.168.1.10
    Put your gateways, DNS servers, jump hosts and SOC analyst
    workstations here.
    """

    networks = []
    raw_value = os.getenv("SEER_PROTECTED_NETWORKS", "")

    for item in raw_value.split(","):
        item = item.strip()

        if not item:
            continue

        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            # A typo must not silently disable protection for the
            # remaining entries, so skip only the invalid one.
            continue

    return networks


def validate_block_target(
    ip_value: str,
    extra_protected: list[str] | None = None,
) -> str:
    """Return a normalized IP, or refuse an unsafe block target."""

    try:
        ip = ipaddress.ip_address(str(ip_value).strip())
    except ValueError:
        raise _unprocessable(f"{ip_value!r} is not a valid IP address.")

    if (
        ip.is_loopback
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_link_local
        or ip.is_reserved
    ):
        raise _unprocessable(
            f"SEER will not block {ip}: it is a loopback, link-local, "
            "multicast or reserved address."
        )

    for network in _protected_networks():
        if ip.version == network.version and ip in network:
            raise _unprocessable(
                f"SEER will not block {ip}: it is in the protected "
                f"network {network}."
            )

    for protected in extra_protected or []:
        try:
            if ip == ipaddress.ip_address(protected):
                raise _unprocessable(
                    f"SEER will not block {ip}: it belongs to "
                    "SEER's own infrastructure or the monitored agent."
                )
        except ValueError:
            continue

    return str(ip)


# ---------------------------------------------------------
# Integration resolution
# ---------------------------------------------------------


def resolve_integration_config(
    db: Session,
    tenant_id: int,
    provider: str,
    config_id: int | None = None,
) -> IntegrationConfig:
    """Find the organization's active integration for a provider."""

    query = db.query(IntegrationConfig).filter(
        IntegrationConfig.organization_id == tenant_id,
        IntegrationConfig.provider == provider,
        IntegrationConfig.is_active.is_(True),
    )

    if config_id is not None:
        config = query.filter(IntegrationConfig.id == int(config_id)).first()

        if config is None:
            raise _unprocessable(
                f"Active {provider} integration {config_id} was not found."
            )

        return config

    configs = query.order_by(IntegrationConfig.id.asc()).limit(2).all()

    if not configs:
        raise _unprocessable(
            f"No active {provider} integration is configured for "
            "this organization."
        )

    if len(configs) > 1:
        raise _unprocessable(
            f"Several {provider} integrations are active. Set "
            "integration_config_id on the request or policy."
        )

    return configs[0]


def build_credentials(config: IntegrationConfig) -> dict[str, Any]:
    """Decrypt credentials for one provider call. Never persist this."""

    try:
        assert_safe_outbound_host(urlparse(config.base_url).hostname)
    except UnsafeIntegrationTarget as exc:
        raise _unprocessable(str(exc))

    return {
        "base_url": config.base_url,
        "username": config.username,
        "secret": get_integration_secret(config),
        "verify_tls": config.verify_tls,
    }


def _integration_host_ip(config: IntegrationConfig) -> list[str]:
    """The manager's own address, when it is configured as an IP."""

    hostname = urlparse(config.base_url).hostname

    try:
        return [str(ipaddress.ip_address(hostname))]
    except (ValueError, TypeError):
        return []


# ---------------------------------------------------------
# Parameter preparation
# ---------------------------------------------------------


def _alert_event(db: Session, alert: Alert) -> Event | None:
    if alert.event_id is None:
        return None

    return (
        db.query(Event)
        .filter(
            Event.id == alert.event_id,
            Event.tenant_id == alert.tenant_id,
        )
        .first()
    )


def normalize_agent_ids(value: Any) -> list[str]:
    if value is None:
        return []

    if isinstance(value, str):
        value = [value]

    if not isinstance(value, list):
        raise _unprocessable("agent_ids must be a list of Wazuh agent IDs.")

    agent_ids = []

    for item in value:
        item = str(item).strip()

        if item == "all":
            return ["all"]

        # Wazuh agent IDs are numeric strings such as "001".
        if not item.isdigit() or len(item) > 8:
            raise _unprocessable(f"{item!r} is not a valid Wazuh agent ID.")

        agent_ids.append(item)

    if len(agent_ids) > MAX_AGENT_IDS:
        raise _unprocessable(
            f"A block can target at most {MAX_AGENT_IDS} agents."
        )

    return list(dict.fromkeys(agent_ids))


def prepare_block_ip_parameters(
    db: Session,
    alert: Alert,
    parameters: dict[str, Any],
) -> dict[str, Any]:
    """
    Fill in and validate the IP, agents and integration for block_ip.

    Defaults come from the alert's event: the attacker's source IP
    is blocked on the agent that reported the activity.
    """

    prepared = dict(parameters)
    event = _alert_event(db, alert)

    ip_value = prepared.get("ip") or (event.source_ip if event else None)

    if not ip_value:
        raise _unprocessable(
            "block_ip needs an IP address, and the alert's event has "
            "no source IP."
        )

    agent_ids = normalize_agent_ids(prepared.get("agent_ids"))

    if not agent_ids and event is not None and event.agent_id:
        agent_ids = normalize_agent_ids([event.agent_id])

    if not agent_ids:
        raise _unprocessable(
            "block_ip needs at least one Wazuh agent. The alert's event "
            "has no agent, so set agent_ids on the request or policy."
        )

    command = prepared.get("command") or DEFAULT_BLOCK_COMMAND

    if command not in ALLOWED_BLOCK_COMMANDS:
        raise _unprocessable(
            f"The active-response command {command!r} is not allowed."
        )

    config = resolve_integration_config(
        db,
        alert.tenant_id,
        "wazuh",
        prepared.get("integration_config_id"),
    )

    protected = _integration_host_ip(config)

    if event is not None and event.agent_ip:
        protected.append(event.agent_ip)

    prepared["ip"] = validate_block_target(ip_value, protected)
    prepared["agent_ids"] = agent_ids
    prepared["command"] = command
    prepared["integration_config_id"] = config.id

    return prepared


def prepare_notify_parameters(
    db: Session,
    alert: Alert,
    parameters: dict[str, Any],
) -> dict[str, Any]:
    prepared = dict(parameters)

    config = resolve_integration_config(
        db,
        alert.tenant_id,
        "webhook",
        prepared.get("integration_config_id"),
    )

    prepared["integration_config_id"] = config.id

    return prepared


PARAMETER_PREPARERS = {
    "block_ip": prepare_block_ip_parameters,
    "notify": prepare_notify_parameters,
}


def prepare_action_parameters(
    db: Session,
    alert: Alert,
    action_name: str,
    parameters: dict[str, Any],
) -> dict[str, Any]:
    """Resolve targets for actions that need them; pass others through."""

    preparer = PARAMETER_PREPARERS.get(action_name)

    if preparer is None:
        return dict(parameters)

    return preparer(db, alert, parameters)
