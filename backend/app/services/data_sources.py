"""Device registry: what an organization has connected to SEER."""

import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.data_source import DataSource
from app.services.integration_credentials import create_integration_credential


@dataclass(frozen=True)
class Product:
    id: str
    label: str
    category: str
    # Ingestion adapter, or "wazuh" for the Wazuh integration endpoint.
    source_type: str
    # Credential provider the device authenticates with.
    key_provider: str = "seer"


PRODUCTS: dict[str, Product] = {
    product.id: product
    for product in (
        # Endpoints and servers
        Product("seer_agent", "SEER agent (Linux)", "endpoints", "agent"),
        Product("linux_server", "Linux server", "endpoints", "linux_syslog"),
        Product("windows_security", "Windows (Security log)", "endpoints", "windows"),
        Product("windows_sysmon", "Windows with Sysmon", "endpoints", "windows"),
        # Network
        Product("fortigate", "Fortinet FortiGate", "network", "firewall"),
        Product("sophos_firewall", "Sophos Firewall", "network", "firewall"),
        Product("linux_firewall", "Linux firewall (UFW / iptables)", "network", "firewall"),
        Product("syslog_firewall", "Other firewall (key=value syslog)", "network", "firewall"),
        # Web
        Product("nginx", "Nginx web server", "web", "web_access"),
        Product("apache", "Apache web server", "web", "web_access"),
        # Email
        Product("microsoft_365", "Microsoft 365 / Exchange Online", "email", "email"),
        Product("email_gateway", "Email gateway (JSON export)", "email", "email"),
        # Security tools and applications
        Product("wazuh", "Wazuh manager", "security_tools", "wazuh", key_provider="wazuh"),
        Product("custom_app", "Custom application (JSON)", "applications", "generic"),
    )
}


def credential_name(device_name: str, product_label: str) -> str:
    """Unique per key, so rotating keys or reusing a device name never clashes."""

    suffix = secrets.token_hex(3)
    return f"{device_name[:70]} ({product_label[:20]}) {suffix}"[:100]


def create_data_source(
    db: Session,
    organization_id: int,
    created_by: int | None,
    product_id: str,
    name: str,
    hostname: str | None = None,
    location: str | None = None,
) -> tuple[DataSource, str]:
    """Register a device and issue its own key. The raw key is returned once."""

    product = PRODUCTS[product_id]

    credential, raw_key = create_integration_credential(
        db=db,
        organization_id=organization_id,
        name=credential_name(name, product.label),
        provider=product.key_provider,
    )

    source = DataSource(
        organization_id=organization_id,
        name=name,
        product=product.id,
        source_type=product.source_type,
        hostname=hostname,
        location=location,
        credential_id=credential.id,
        created_by=created_by,
    )

    db.add(source)
    db.commit()
    db.refresh(source)

    return source, raw_key


def get_source_for_credential(db: Session, credential_id: int) -> DataSource | None:
    return (
        db.query(DataSource)
        .filter(DataSource.credential_id == credential_id)
        .first()
    )


def record_delivery(
    db: Session,
    credential_id: int,
    stored: int,
    summary: str | None,
    client_ip: str | None = None,
) -> None:
    """Update per-device health after a successful delivery."""

    if stored <= 0:
        return

    source = get_source_for_credential(db, credential_id)

    if source is None:
        return

    source.events_received = (source.events_received or 0) + stored
    source.last_event_at = datetime.now(timezone.utc)

    if summary:
        source.last_event_summary = summary[:500]

    if client_ip:
        source.last_seen_ip = client_ip[:45]

    db.commit()


def record_heartbeat(
    db: Session,
    credential_id: int,
    client_ip: str | None,
    info: dict,
) -> DataSource | None:
    """The installed agent checked in. Proves the agent itself is running."""

    source = get_source_for_credential(db, credential_id)

    if source is None:
        return None

    now = datetime.now(timezone.utc)
    source.last_heartbeat_at = now
    source.last_test_at = now
    source.last_test_ip = (client_ip or "")[:45] or None
    source.agent_info = info

    # The agent knows its own hostname; use it if none was entered.
    if not source.hostname and info.get("hostname"):
        source.hostname = str(info["hostname"])[:255]

    db.commit()
    db.refresh(source)

    return source


def record_connection_test(
    db: Session,
    credential_id: int,
    client_ip: str | None,
) -> DataSource | None:
    """The device proved it can reach SEER with its key."""

    source = get_source_for_credential(db, credential_id)

    if source is None:
        return None

    source.last_test_at = datetime.now(timezone.utc)
    source.last_test_ip = (client_ip or "")[:45] or None
    db.commit()
    db.refresh(source)

    return source
