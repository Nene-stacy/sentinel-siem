"""
SEER common event schema.

Any source that can send JSON can use this directly, and it is the
format the SEER agent ships. Field names match SEER's Event model:

{
  "timestamp": "2026-11-28T14:02:01Z",
  "event_type": "authentication_failure",
  "severity": 2,
  "source_ip": "203.0.113.7",
  "username": "admin",
  "hostname": "web-01",
  "message": "...",
  "id": "optional stable id for replay protection",
  "signal": {"rule": "...", "title": "...", "severity": 4}   # optional
}

Some event types are findings by definition (for example ARP
spoofing reported by the agent) and raise a signal even without one.
"""

from typing import Any

from app.services.ingestion.base import (
    NormalizedEvent,
    Signal,
    adapter_registry,
    clamp_severity,
    clean,
    to_int,
)
from app.services.ingestion.timestamps import parse_timestamp


STRING_FIELDS = (
    "message", "action", "outcome", "source_ip", "destination_ip",
    "network_protocol", "hostname", "agent_id", "agent_name", "agent_ip",
    "username", "process_name", "process_id", "process_command_line",
    "windows_event_id", "logon_type", "authentication_package",
    "failure_reason", "event_status", "rule_id", "rule_name",
)

# event_type -> (rule, title template, severity, MITRE technique)
IMPLICIT_SIGNALS = {
    "arp_spoofing": (
        "mitm:arp_spoofing",
        "ARP spoofing detected on {hostname}: {destination_ip} is now claimed by {source_ip}",
        5,
        "T1557.002",
    ),
    "dhcp_spoofing": (
        "mitm:rogue_dhcp",
        "Rogue DHCP server {source_ip} detected by {hostname}",
        5,
        "T1557.003",
    ),
    "dns_spoofing": (
        "mitm:dns_spoofing",
        "DNS responses spoofed on {hostname}",
        5,
        "T1557",
    ),
    "tls_interception": (
        "mitm:tls_interception",
        "Unexpected TLS certificate presented to {hostname} for {destination_ip}",
        4,
        "T1557",
    ),
    "malware_detected": (
        "endpoint:malware",
        "Malware detected on {hostname}",
        5,
        "T1204",
    ),
    "ransomware_behavior": (
        "endpoint:ransomware",
        "Ransomware behaviour on {hostname}",
        5,
        "T1486",
    ),
}


class _SafeDict(dict):
    def __missing__(self, key):
        return "unknown"


class GenericEventAdapter:
    name = "generic"
    description = (
        "SEER common event schema (JSON). Used by the SEER agent, custom "
        "applications, cloud functions and log forwarders."
    )
    input_format = "json"

    def parse(self, record: Any) -> NormalizedEvent | None:
        if not isinstance(record, dict):
            return None

        event_type = clean(record.get("event_type"))

        if event_type is None:
            return None

        event = NormalizedEvent(
            event_type=event_type.lower()[:100],
            severity=clamp_severity(record.get("severity"), 1),
            timestamp=parse_timestamp(record.get("timestamp")),
            source=clean(record.get("source")),
            source_port=to_int(record.get("source_port")),
            destination_port=to_int(record.get("destination_port")),
            external_id=clean(record.get("id")),
        )

        for name in STRING_FIELDS:
            setattr(event, name, clean(record.get(name)))

        for name in ("mitre_tactics", "mitre_techniques"):
            value = record.get(name)

            if isinstance(value, list):
                setattr(event, name, [str(item)[:50] for item in value[:20]])

        extra = record.get("metadata")

        if isinstance(extra, dict):
            event.metadata.update(extra)

        signal = record.get("signal")

        if isinstance(signal, dict) and clean(signal.get("rule")):
            event.signal = Signal(
                rule=str(signal["rule"])[:80],
                title=str(signal.get("title") or signal["rule"])[:255],
                severity=clamp_severity(signal.get("severity"), event.severity),
                mitre_techniques=[
                    str(item)[:50] for item in (signal.get("mitre_techniques") or [])[:10]
                ],
            )

        elif event.event_type in IMPLICIT_SIGNALS:
            rule, template, severity, technique = IMPLICIT_SIGNALS[event.event_type]
            event.severity = max(event.severity, severity)
            event.signal = Signal(
                rule=rule,
                title=template.format_map(_SafeDict(
                    hostname=event.hostname or "unknown host",
                    source_ip=event.source_ip or "unknown",
                    destination_ip=event.destination_ip or "unknown",
                ))[:255],
                severity=severity,
                mitre_techniques=[technique],
            )

        return event


adapter_registry.register(GenericEventAdapter())
