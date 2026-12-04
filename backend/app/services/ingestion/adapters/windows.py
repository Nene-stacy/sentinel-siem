"""
Windows Security and Sysmon events.

Accepts the common JSON shapes produced by Winlogbeat
({"winlog": {"event_id", "event_data", "computer_name", ...}}),
NXLog im_msvistalog ({"EventID", "Hostname", "Channel", ...} with
event data flattened), and flat exports ({"EventID", "Computer",
"EventData": {...}}).
"""

import re
from typing import Any

from app.services.ingestion.base import (
    NormalizedEvent,
    Signal,
    adapter_registry,
    clean,
    to_int,
)
from app.services.ingestion.timestamps import parse_timestamp


SECURITY_EVENT_TYPES = {
    4624: ("authentication_success", 1),
    4625: ("authentication_failure", 2),
    4648: ("explicit_credential_logon", 2),
    4672: ("special_privileges_assigned", 1),
    4720: ("account_created", 2),
    4722: ("account_enabled", 2),
    4724: ("password_reset_attempt", 2),
    4726: ("account_deleted", 3),
    4728: ("group_membership_added", 3),
    4732: ("group_membership_added", 3),
    4756: ("group_membership_added", 3),
    4740: ("account_locked_out", 3),
    4768: ("kerberos_tgt_request", 1),
    4771: ("authentication_failure", 2),  # Kerberos pre-auth failed
    4776: ("credential_validation", 1),
    1102: ("audit_log_cleared", 5),
    7045: ("service_installed", 3),
}

SYSMON_EVENT_TYPES = {
    1: ("process_creation", 1),
    3: ("network_connection", 1),
    7: ("image_loaded", 1),
    8: ("remote_thread_created", 3),
    10: ("process_access", 2),
    11: ("file_created", 1),
    12: ("registry_change", 1),
    13: ("registry_change", 1),
    22: ("dns_query", 1),
    23: ("file_deleted", 1),
}

PRIVILEGED_GROUPS = {
    "administrators",
    "domain admins",
    "enterprise admins",
    "schema admins",
    "backup operators",
}

# Command lines that are strong attack indicators on their own.
SUSPICIOUS_COMMANDS = [
    (re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.I),
     "shadow_copy_deletion", "Shadow copies deleted (ransomware behaviour)", 5, "T1490"),
    (re.compile(r"wbadmin(\.exe)?\s+delete\s+catalog", re.I),
     "backup_catalog_deletion", "Backup catalog deleted", 5, "T1490"),
    (re.compile(r"powershell.*\s-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I),
     "encoded_powershell", "Encoded PowerShell command executed", 4, "T1059.001"),
    (re.compile(r"mimikatz|sekurlsa::|lsadump::", re.I),
     "credential_dumping_tool", "Credential dumping tool executed", 5, "T1003"),
    (re.compile(r"procdump.*lsass|comsvcs\.dll.*minidump", re.I),
     "lsass_dump", "LSASS memory dump attempted", 5, "T1003.001"),
    (re.compile(r"certutil.*-urlcache.*-f", re.I),
     "certutil_download", "certutil used to download a file", 4, "T1105"),
    (re.compile(r"wevtutil(\.exe)?\s+cl\s", re.I),
     "event_log_cleared_cli", "Event log cleared from the command line", 5, "T1070.001"),
]

LSASS = re.compile(r"\\lsass\.exe$", re.I)

# When a shipper sends Windows "string inserts" (an ordered list)
# instead of named EventData, these positions give the field names.
# Positions follow Microsoft's event schemas and Sysmon schema 4.x.
SECURITY_INSERTS = {
    4624: {5: "TargetUserName", 8: "LogonType", 10: "AuthenticationPackageName",
           17: "ProcessName", 18: "IpAddress", 19: "IpPort"},
    4625: {5: "TargetUserName", 7: "Status", 8: "FailureReason", 9: "SubStatus",
           10: "LogonType", 12: "AuthenticationPackageName", 18: "ProcessName",
           19: "IpAddress", 20: "IpPort"},
    4720: {0: "TargetUserName"},
    4726: {0: "TargetUserName"},
    4740: {0: "TargetUserName"},
    4728: {0: "MemberName", 2: "TargetUserName"},
    4732: {0: "MemberName", 2: "TargetUserName"},
    4756: {0: "MemberName", 2: "TargetUserName"},
    7045: {0: "ServiceName", 1: "ImagePath"},
}

SYSMON_INSERTS = {
    1: {3: "ProcessId", 4: "Image", 10: "CommandLine", 12: "User",
        17: "Hashes", 20: "ParentImage"},
    3: {3: "ProcessId", 4: "Image", 5: "User", 6: "Protocol", 9: "SourceIp",
        11: "SourcePort", 14: "DestinationIp", 16: "DestinationPort"},
    10: {3: "SourceProcessId", 5: "SourceImage", 8: "TargetImage"},
    22: {3: "ProcessId", 4: "QueryName"},
}


def _first(data: dict, *keys: str) -> Any:
    for key in keys:
        value = data.get(key)

        if value not in (None, "", "-"):
            return value

    return None


class WindowsEventAdapter:
    name = "windows"
    description = (
        "Windows Security log and Sysmon events as JSON "
        "(Winlogbeat, NXLog or flat EventID/EventData exports)."
    )
    input_format = "json"

    def parse(self, record) -> NormalizedEvent | None:
        if not isinstance(record, dict):
            return None

        winlog = record.get("winlog") if isinstance(record.get("winlog"), dict) else {}

        event_id = to_int(
            _first(winlog, "event_id")
            or _first(record, "EventID", "event_id", "EventId", "Id")
        )

        if event_id is None:
            return None

        # Event data may be nested (Winlogbeat, exports) or flat (NXLog).
        data = {}
        data.update(record)

        for nested in (
            record.get("EventData"),
            record.get("event_data"),
            winlog.get("event_data"),
        ):
            if isinstance(nested, dict):
                data.update(nested)

        channel_hint = str(
            _first(winlog, "channel")
            or _first(record, "Channel", "channel", "SourceName", "provider")
            or ""
        ).lower()
        inserts = record.get("StringInserts")

        if isinstance(inserts, list) and not any(
            isinstance(record.get(key), dict)
            for key in ("EventData", "event_data")
        ):
            positions = (
                SYSMON_INSERTS if "sysmon" in channel_hint else SECURITY_INSERTS
            ).get(event_id, {})

            for index, field_name in positions.items():
                if index < len(inserts):
                    data.setdefault(field_name, inserts[index])

        channel = str(
            _first(winlog, "channel")
            or _first(record, "Channel", "channel", "SourceName", "provider")
            or ""
        )
        provider = str(
            _first(winlog, "provider_name")
            or _first(record, "ProviderName", "SourceName", "Provider")
            or ""
        )
        is_sysmon = "sysmon" in channel.lower() or "sysmon" in provider.lower()

        host = record.get("host") if isinstance(record.get("host"), dict) else {}
        hostname = (
            _first(winlog, "computer_name")
            or _first(record, "Computer", "Hostname", "computer_name")
            or _first(host, "name", "hostname")
        )

        table = SYSMON_EVENT_TYPES if is_sysmon else SECURITY_EVENT_TYPES
        event_type, severity = table.get(event_id, ("windows_event", 1))

        external_id = _first(winlog, "record_id") or _first(record, "RecordNumber", "EventRecordID")

        event = NormalizedEvent(
            event_type=event_type,
            severity=severity,
            timestamp=parse_timestamp(
                _first(record, "@timestamp", "TimeCreated", "EventTime", "timestamp")
            ),
            source="sysmon" if is_sysmon else "windows",
            windows_event_id=str(event_id),
            hostname=clean(hostname),
            message=clean(_first(record, "Message", "message")),
            metadata={"channel": channel or None, "provider": provider or None},
            external_id=(
                f"{hostname}:{channel}:{external_id}"
                if external_id is not None and hostname
                else None
            ),
        )

        if is_sysmon:
            return self._sysmon(event, event_id, data)

        return self._security(event, event_id, data)

    # -----------------------------------------------------

    def _security(self, event: NormalizedEvent, event_id: int, data: dict) -> NormalizedEvent:
        event.username = clean(_first(data, "TargetUserName", "SubjectUserName"))
        event.source_ip = clean(_first(data, "IpAddress", "SourceAddress"))
        event.source_port = to_int(_first(data, "IpPort"))
        event.logon_type = clean(_first(data, "LogonType"))
        event.authentication_package = clean(
            _first(data, "AuthenticationPackageName", "PackageName")
        )
        event.failure_reason = clean(_first(data, "FailureReason"))
        event.process_name = clean(_first(data, "ProcessName"))

        status = clean(_first(data, "Status"))
        sub_status = clean(_first(data, "SubStatus"))

        if status or sub_status:
            event.event_status = f"{status or 'unknown'}; sub_status={sub_status}" if sub_status else status

        # Local logons report the loopback address or "-".
        if event.source_ip in ("::1", "127.0.0.1"):
            event.metadata["local_logon"] = True

        if event.event_type.startswith("authentication_"):
            event.action = "logon"
            event.outcome = event.event_type.rsplit("_", 1)[1]

        if event_id == 1102:
            event.signal = Signal(
                rule="security_log_cleared",
                title=f"Windows Security log cleared on {event.hostname}",
                severity=5,
                mitre_techniques=["T1070.001"],
            )

        if event.event_type == "group_membership_added":
            group = str(_first(data, "TargetUserName") or "")
            member = clean(_first(data, "MemberName", "MemberSid"))
            event.username = member or event.username
            event.metadata["group"] = group

            if group.lower() in PRIVILEGED_GROUPS:
                event.severity = 4
                event.signal = Signal(
                    rule="privileged_group_added",
                    title=f"{member} added to {group} on {event.hostname}",
                    severity=4,
                    mitre_techniques=["T1098"],
                )

        if event_id == 7045:
            service_file = clean(_first(data, "ImagePath", "ServiceFileName"))
            event.process_command_line = service_file

        return event

    def _sysmon(self, event: NormalizedEvent, event_id: int, data: dict) -> NormalizedEvent:
        event.process_name = clean(_first(data, "Image"))
        event.process_id = clean(_first(data, "ProcessId"))
        event.process_command_line = clean(_first(data, "CommandLine"))
        event.username = clean(_first(data, "User"))

        if event_id == 1:
            event.metadata["parent_image"] = clean(_first(data, "ParentImage"))
            event.metadata["hashes"] = clean(_first(data, "Hashes"))

            command_line = event.process_command_line or ""

            for pattern, rule, title, severity, technique in SUSPICIOUS_COMMANDS:
                if pattern.search(command_line):
                    event.severity = severity
                    event.signal = Signal(
                        rule=rule,
                        title=f"{title} on {event.hostname}",
                        severity=severity,
                        mitre_techniques=[technique],
                    )
                    break

        elif event_id == 3:
            event.source_ip = clean(_first(data, "SourceIp"))
            event.destination_ip = clean(_first(data, "DestinationIp"))
            event.source_port = to_int(_first(data, "SourcePort"))
            event.destination_port = to_int(_first(data, "DestinationPort"))
            event.network_protocol = clean(_first(data, "Protocol"))

        elif event_id == 10:
            target = str(_first(data, "TargetImage") or "")
            event.metadata["target_image"] = target

            if LSASS.search(target):
                event.severity = 4
                event.signal = Signal(
                    rule="lsass_access",
                    title=f"Process accessed LSASS memory on {event.hostname}",
                    severity=4,
                    mitre_techniques=["T1003.001"],
                )

        elif event_id == 22:
            event.metadata["query_name"] = clean(_first(data, "QueryName"))

        return event


adapter_registry.register(WindowsEventAdapter())
