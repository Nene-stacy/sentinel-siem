"""
Firewall and network security device logs.

Handles key=value logs, which covers FortiGate, Sophos, WatchGuard,
many Cisco/Palo Alto syslog templates, and Linux iptables/UFW kernel
logs ("[UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=... DPT=22"). Also accepts
the same fields as a JSON object.
"""

import re
import shlex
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


_KV = re.compile(r'([A-Za-z_][\w.-]*)=("(?:[^"\\]|\\.)*"|\S*)')

DENY_ACTIONS = {"deny", "denied", "drop", "dropped", "block", "blocked",
                "reject", "rejected", "reset", "close-deny", "server-rst",
                "client-rst"}
ALLOW_ACTIONS = {"accept", "accepted", "allow", "allowed", "pass", "permit",
                 "permitted", "close", "start", "ip-conn", "timeout"}

IPS_SEVERITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1,
                "information": 1}


def _pick(fields: dict[str, str], *keys: str) -> str | None:
    for key in keys:
        value = clean(fields.get(key))

        if value is not None:
            return value

    return None


def parse_key_values(line: str) -> dict[str, str]:
    fields = {}

    for key, value in _KV.findall(line):
        if value.startswith('"'):
            try:
                value = shlex.split(value)[0]
            except ValueError:
                value = value.strip('"')

        fields[key.lower()] = value

    return fields


class FirewallAdapter:
    name = "firewall"
    description = (
        "Firewall / IPS logs in key=value form (FortiGate, Sophos, "
        "iptables/UFW kernel logs, generic) or the same fields as JSON."
    )
    input_format = "text"

    def parse(self, record: Any) -> NormalizedEvent | None:
        if isinstance(record, dict):
            fields = {str(k).lower(): str(v) for k, v in record.items() if v is not None}
            raw = None
        else:
            raw = str(record).strip()

            if not raw:
                return None

            fields = parse_key_values(raw)

        if not fields:
            return None

        source_ip = _pick(fields, "srcip", "src", "src_ip", "source_ip", "sourceip")
        destination_ip = _pick(fields, "dstip", "dst", "dst_ip", "destination_ip", "destip")

        if source_ip is None and destination_ip is None:
            return None

        # UFW/iptables have no action field; the prefix tells us.
        # Sophos Firewall reports the verdict in log_subtype ("Denied").
        action = (
            _pick(fields, "action", "act", "fw_action", "disposition", "log_subtype")
            or ""
        ).lower()

        if not action and raw:
            upper = raw.upper()

            if "BLOCK" in upper or "DROP" in upper or "REJECT" in upper or "DENY" in upper:
                action = "drop"
            elif "ALLOW" in upper or "ACCEPT" in upper:
                action = "accept"

        if action in DENY_ACTIONS:
            event_type, outcome = "firewall_deny", "failure"
        elif action in ALLOW_ACTIONS:
            event_type, outcome = "firewall_allow", "success"
        else:
            event_type, outcome = "network_connection", None

        date = _pick(fields, "date")
        time = _pick(fields, "time")
        timestamp = parse_timestamp(
            _pick(fields, "eventtime", "timestamp", "@timestamp", "devtime")
            if not (date and time)
            else f"{date}T{time}"
        )

        # FortiGate eventtime is nanoseconds since the epoch.
        if timestamp is None and fields.get("eventtime", "").isdigit():
            timestamp = parse_timestamp(int(fields["eventtime"][:13]))

        event = NormalizedEvent(
            event_type=event_type,
            severity=2 if event_type == "firewall_deny" else 1,
            timestamp=timestamp,
            source="firewall",
            action=action or None,
            outcome=outcome,
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=to_int(_pick(fields, "srcport", "spt", "src_port", "sport")),
            destination_port=to_int(_pick(fields, "dstport", "dpt", "dst_port", "dport")),
            network_protocol=_pick(fields, "proto", "protocol", "service"),
            hostname=_pick(fields, "devname", "device_name", "hostname", "host"),
            username=_pick(fields, "user", "srcuser", "unauthuser"),
            rule_id=_pick(fields, "policyid", "rule_id", "ruleid", "fw_rule"),
            message=raw[:4000] if raw else None,
            metadata={
                "device": _pick(fields, "devname", "device_name"),
                "interface_in": _pick(fields, "srcintf", "in"),
                "interface_out": _pick(fields, "dstintf", "out"),
                "log_type": _pick(fields, "type"),
                "log_subtype": _pick(fields, "subtype"),
            },
        )

        # IPS / threat-prevention hits are findings on their own.
        attack = _pick(
            fields, "attack", "threat", "signature", "attackname", "virus",
            "signature_msg",  # Sophos IPS
        )
        subtype = (_pick(fields, "subtype", "log_type", "type") or "").lower()

        if attack or subtype in ("ips", "idp", "anomaly", "virus", "threat"):
            level = (_pick(fields, "severity", "level", "crlevel") or "").lower()
            severity = IPS_SEVERITY.get(level) or clamp_severity(level, 3)
            event.event_type = "ids_alert"
            event.severity = severity
            event.rule_name = attack
            event.signal = Signal(
                rule=f"ips:{attack or subtype}",
                title=f"Firewall IPS detected {attack or subtype} from {source_ip}",
                severity=severity,
            )

        return event


adapter_registry.register(FirewallAdapter())
