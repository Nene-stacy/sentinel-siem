"""
Shared contract for SEER ingestion adapters.

An adapter turns one raw record from a source (a syslog line, a
Windows event, a firewall log, an access log line, an email gateway
event) into a NormalizedEvent. The pipeline stores it, deduplicates
replays, raises signals as alerts, and triggers detection.

Adapters must never touch the database. They only parse.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol


@dataclass
class Signal:
    """
    A record that is a security finding on its own.

    For example an IPS hit, a phishing verdict, a cleared audit log
    or ARP spoofing reported by an agent. Signals become alerts; the
    pipeline groups repeats into one open alert per rule and entity.
    """

    rule: str
    title: str
    severity: int
    mitre_techniques: list[str] = field(default_factory=list)


@dataclass
class NormalizedEvent:
    event_type: str
    severity: int = 1
    timestamp: datetime | None = None
    source: str | None = None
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
    metadata: dict[str, Any] = field(default_factory=dict)
    # A stable ID from the source, when it has one. Used for
    # replay protection instead of hashing the raw record.
    external_id: str | None = None
    signal: Signal | None = None


class IngestionAdapter(Protocol):
    # The {source_type} in /api/v1/ingest/{source_type}.
    name: str
    description: str
    # "json" adapters receive dicts; "text" adapters receive lines.
    input_format: str

    def parse(self, record: Any) -> NormalizedEvent | None:
        """Return None for records that carry no security value."""
        ...


class AdapterRegistry:
    def __init__(self):
        self._adapters: dict[str, IngestionAdapter] = {}

    def register(self, adapter: IngestionAdapter) -> None:
        if adapter.name in self._adapters:
            raise ValueError(f"Adapter already registered: {adapter.name}")

        self._adapters[adapter.name] = adapter

    def get(self, name: str) -> IngestionAdapter | None:
        return self._adapters.get(name)

    def describe(self) -> list[dict[str, str]]:
        return [
            {
                "source_type": adapter.name,
                "description": adapter.description,
                "input_format": adapter.input_format,
            }
            for adapter in self._adapters.values()
        ]


adapter_registry = AdapterRegistry()


def clamp_severity(value: Any, default: int = 1) -> int:
    try:
        return max(1, min(5, int(value)))
    except (TypeError, ValueError):
        return default


def to_int(value: Any) -> int | None:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError, AttributeError):
        return None

    return number if 0 <= number <= 65535 else None


def clean(value: Any) -> str | None:
    """Turn '-', '' and placeholder values into None."""

    if value is None:
        return None

    text = str(value).strip()

    if text in ("", "-", "N/A", "n/a", "null", "None"):
        return None

    return text
