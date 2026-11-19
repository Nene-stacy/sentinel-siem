
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class SecurityEvent(BaseModel):
    timestamp: datetime
    source: str
    event_type: str
    severity: int

    message: str | None = None
    action: str | None = None
    outcome: str | None = None

    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    network_protocol: str | None = None

    hostname: str | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    agent_ip: str | None = None
    username: str | None = None

    process_name: str | None = None
    process_id: str | None = None
    process_command_line: str | None = None

    windows_event_id: str | None = None
    logon_type: str | None = None
    authentication_package: str | None = None
    failure_reason: str | None = None
    event_status: str | None = None

    rule_id: str | None = None
    rule_name: str | None = None
    mitre_tactics: list[str] | None = None
    mitre_techniques: list[str] | None = None

    raw_data: dict[str, Any] | None = None
    event_metadata: dict[str, Any] | None = None

class EventResponse(SecurityEvent):
    id: int
    model_config = ConfigDict(from_attributes=True)
