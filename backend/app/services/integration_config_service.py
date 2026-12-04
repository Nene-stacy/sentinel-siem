
"""Organization-scoped configuration for outbound integrations."""

import ipaddress
import os
import socket
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.integration_config import IntegrationConfig
from app.services.secret_encryption import encrypt_secret, decrypt_secret

class UnsafeIntegrationTarget(ValueError):
    pass


def _loopback_allowed() -> bool:
    # For a lab where Wazuh runs on the same host as SEER.
    return os.getenv("SEER_ALLOW_LOOPBACK_INTEGRATIONS", "").lower() == "true"


def assert_safe_outbound_host(hostname: str) -> None:
    """
    SSRF protection for outbound integrations.

    Private networks are allowed (a Wazuh manager or firewall is
    usually internal), but cloud metadata, link-local, multicast,
    unspecified and, by default, loopback addresses are refused.
    Every address the name resolves to is checked, and this runs
    again at call time to limit DNS rebinding.
    """

    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise UnsafeIntegrationTarget(
            f"The integration host {hostname!r} could not be resolved."
        ) from exc

    for info in infos:
        address = ipaddress.ip_address(info[4][0].split("%", 1)[0])

        if address.is_loopback and _loopback_allowed():
            continue

        if (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        ):
            raise UnsafeIntegrationTarget(
                f"SEER will not connect to {hostname} ({address}): "
                "loopback, link-local and metadata addresses are blocked."
            )


def _validate_base_url(base_url: str) -> str:
    """Accept HTTP(S) provider URLs without embedded credentials."""
    parsed = urlparse(base_url.strip())

    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("A valid HTTP or HTTPS integration URL is required.")

    assert_safe_outbound_host(parsed.hostname)

    return base_url.strip().rstrip("/")

def create_integration_config(
    db: Session,
    organization_id: int,
    provider: str,
    name: str,
    base_url: str,
    username: str | None = None,
    secret: str | None = None,
    verify_tls: bool = True,
) -> IntegrationConfig:
    """Create an integration configuration for one organization."""

    config = IntegrationConfig(
        organization_id=organization_id,
        provider=provider.strip().lower(),
        name=name.strip(),
        base_url=_validate_base_url(base_url),
        username=username.strip() if username else None,
        encrypted_secret=encrypt_secret(secret) if secret else None,
        verify_tls=verify_tls,
        is_active=True,
    )

    db.add(config)
    db.commit()
    db.refresh(config)

    return config

def list_integration_configs(
    db: Session,
    organization_id: int,
) -> list[IntegrationConfig]:
    """List configurations belonging only to the requested organization."""

    statement = (
        select(IntegrationConfig)
        .where(IntegrationConfig.organization_id == organization_id)
        .order_by(IntegrationConfig.created_at.desc())
    )

    return list(db.scalars(statement).all())

def get_integration_config(
    db: Session,
    organization_id: int,
    config_id: int,
) -> IntegrationConfig | None:
    """Retrieve a configuration without crossing organization boundaries."""

    statement = select(IntegrationConfig).where(
        IntegrationConfig.id == config_id,
        IntegrationConfig.organization_id == organization_id,
    )

    return db.scalar(statement)

def get_integration_secret(
    config: IntegrationConfig,
) -> str | None:
    """Decrypt a secret for internal provider use only."""

    if not config.encrypted_secret:
        return None

    return decrypt_secret(config.encrypted_secret)

def deactivate_integration_config(
    db: Session,
    organization_id: int,
    config_id: int,
) -> IntegrationConfig | None:
    """Disable an organization's integration without deleting its settings."""

    config = get_integration_config(db, organization_id, config_id)

    if config is None:
        return None

    config.is_active = False
    db.commit()
    db.refresh(config)

    return config