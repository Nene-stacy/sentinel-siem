"""
Linux syslog and authentication logs.

Accepts raw lines as written to /var/log/auth.log, /var/log/secure
or forwarded by rsyslog/syslog-ng, in RFC 3164 or RFC 5424 form,
with or without a <PRI> prefix.
"""

import re

from app.services.ingestion.base import (
    NormalizedEvent,
    Signal,
    adapter_registry,
    to_int,
)
from app.services.ingestion.timestamps import parse_timestamp


# <PRI>?  then RFC 5424 "1 2026-11-28T15:02:01Z host app pid msgid -"
_RFC5424 = re.compile(
    r"^(?:<\d{1,3}>)?1 (?P<ts>\S+) (?P<host>\S+) (?P<prog>\S+) "
    r"(?P<pid>\S+) \S+ (?:-|\[.*?\]) ?(?P<msg>.*)$"
)

# <PRI>?  then "Nov 28 15:02:01 host prog[pid]: msg"
# or an ISO timestamp from rsyslog's high-precision template.
_RFC3164 = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<ts>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) "
    r"(?P<host>\S+) (?P<prog>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)

_SSH_FAILED = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\da-fA-F.:]+) port (?P<port>\d+)"
)
_SSH_INVALID_USER = re.compile(
    r"Invalid user (?P<user>\S*) from (?P<ip>[\da-fA-F.:]+)(?: port (?P<port>\d+))?"
)
_SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from "
    r"(?P<ip>[\da-fA-F.:]+) port (?P<port>\d+)"
)
_PAM_FAILURE = re.compile(
    r"authentication failure;.*?(?:rhost=(?P<ip>[\da-fA-F.:]*))?\s*"
    r"(?:user=(?P<user>\S+))?\s*$"
)
_SUDO = re.compile(
    r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"
)
_SUDO_FAILED = re.compile(r"(?P<user>\S+) : .*incorrect password attempts")
_USER_ADDED = re.compile(r"new user: name=(?P<user>[^,\s]+)")
_GROUP_ADDED = re.compile(
    r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"
)

PRIVILEGED_GROUPS = {"sudo", "wheel", "root", "admin", "adm"}


class LinuxSyslogAdapter:
    name = "linux_syslog"
    description = (
        "Linux auth.log / secure / syslog lines (sshd, PAM, sudo, "
        "useradd, usermod), RFC 3164 or RFC 5424."
    )
    input_format = "text"

    def parse(self, record) -> NormalizedEvent | None:
        line = str(record).strip()

        if not line:
            return None

        header = _RFC5424.match(line) or _RFC3164.match(line)

        if header:
            timestamp = parse_timestamp(header.group("ts"))
            hostname = header.group("host")
            program = header.group("prog")
            pid = header.group("pid")
            message = header.group("msg")
        else:
            timestamp, hostname, program, pid, message = (
                None, None, None, None, line,
            )

        event = NormalizedEvent(
            event_type="syslog",
            timestamp=timestamp,
            source="linux",
            hostname=hostname,
            process_name=program,
            process_id=pid if pid and pid != "-" else None,
            message=line,
        )

        if program and program.startswith("sshd"):
            return self._sshd(event, message)

        if program == "sudo":
            return self._sudo(event, message)

        if program in ("useradd", "usermod", "gpasswd"):
            return self._account(event, message)

        if "authentication failure;" in message:
            match = _PAM_FAILURE.search(message)

            if match:
                event.event_type = "authentication_failure"
                event.severity = 2
                event.action = "logon"
                event.outcome = "failure"
                event.source_ip = match.group("ip") or None
                event.username = match.group("user")
                return event

        return event

    def _sshd(self, event: NormalizedEvent, message: str) -> NormalizedEvent:
        for pattern, outcome in (
            (_SSH_FAILED, "failure"),
            (_SSH_INVALID_USER, "failure"),
            (_SSH_ACCEPTED, "success"),
        ):
            match = pattern.search(message)

            if not match:
                continue

            event.event_type = f"authentication_{outcome}"
            event.action = "logon"
            event.outcome = outcome
            event.severity = 2 if outcome == "failure" else 1
            event.username = match.group("user") or None
            event.source_ip = match.group("ip")
            event.source_port = to_int(match.groupdict().get("port"))
            event.destination_port = 22
            event.network_protocol = "ssh"
            event.authentication_package = match.groupdict().get("method")

            if "invalid user" in message.lower():
                event.failure_reason = "invalid user"

            return event

        return event

    def _sudo(self, event: NormalizedEvent, message: str) -> NormalizedEvent:
        failed = _SUDO_FAILED.search(message)

        if failed:
            event.event_type = "privilege_escalation_failure"
            event.severity = 3
            event.username = failed.group("user")
            event.outcome = "failure"
            return event

        match = _SUDO.search(message)

        if match:
            event.event_type = "privilege_use"
            event.username = match.group("user")
            event.process_command_line = match.group("cmd")[:2000]
            event.metadata["target_user"] = match.group("target")
            event.outcome = "success"

        return event

    def _account(self, event: NormalizedEvent, message: str) -> NormalizedEvent:
        added = _USER_ADDED.search(message)

        if added:
            event.event_type = "account_created"
            event.severity = 2
            event.username = added.group("user")
            return event

        group = _GROUP_ADDED.search(message)

        if group:
            event.event_type = "group_membership_added"
            event.username = group.group("user")
            event.metadata["group"] = group.group("group")

            if group.group("group") in PRIVILEGED_GROUPS:
                event.severity = 4
                event.signal = Signal(
                    rule="privileged_group_added",
                    title=(
                        f"{group.group('user')} added to privileged "
                        f"group {group.group('group')} on {event.hostname}"
                    ),
                    severity=4,
                    mitre_techniques=["T1098"],
                )

        return event


adapter_registry.register(LinuxSyslogAdapter())
