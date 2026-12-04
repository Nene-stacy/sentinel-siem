"""
Web server and web application access logs.

Parses Nginx/Apache "combined" and "common" log lines, or the same
fields as JSON (for apps that log JSON). Failed logins on login
endpoints become authentication_failure events, so SEER's brute-force
and failed-then-success rules cover web applications too.
"""

import re
from typing import Any
from urllib.parse import unquote_plus

from app.services.ingestion.base import (
    NormalizedEvent,
    Signal,
    adapter_registry,
    clean,
    to_int,
)
from app.services.ingestion.timestamps import parse_timestamp


_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)

LOGIN_PATH = re.compile(
    r"/(login|signin|sign-in|logon|auth|authenticate|session|sessions|"
    r"wp-login\.php|xmlrpc\.php|user/login|admin|api/v\d+/auth[^ ?]*|"
    r"api/v\d+/login|oauth/token|token)(/|\?|$)",
    re.I,
)

WEB_ATTACKS = [
    ("sql_injection", "SQL injection attempt", 4, "T1190",
     re.compile(r"(union(\s|/\*.*?\*/)+select|'\s*or\s*'?\d+'?\s*=\s*'?\d|"
                r"sleep\(\d+\)|benchmark\(|information_schema|;\s*drop\s+table)", re.I)),
    ("path_traversal", "Path traversal attempt", 4, "T1190",
     re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini)", re.I)),
    ("xss", "Cross-site scripting attempt", 3, "T1189",
     re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=)", re.I)),
    ("command_injection", "Command injection attempt", 5, "T1190",
     re.compile(r"(;|\||`|\$\()\s*(cat|wget|curl|bash|sh|nc|id|whoami)\b", re.I)),
    ("log4shell", "Log4Shell (JNDI) exploitation attempt", 5, "T1190",
     re.compile(r"\$\{jndi:", re.I)),
]

SCANNER_AGENTS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|acunetix|nessus)",
    re.I,
)


class WebAccessLogAdapter:
    name = "web_access"
    description = (
        "Nginx / Apache access logs (combined or common format) or JSON "
        "access records from web applications and APIs."
    )
    input_format = "text"

    def parse(self, record: Any) -> NormalizedEvent | None:
        if isinstance(record, dict):
            fields = {
                "ip": record.get("client_ip") or record.get("remote_addr") or record.get("ip"),
                "user": record.get("user") or record.get("username"),
                "ts": record.get("timestamp") or record.get("time"),
                "method": record.get("method"),
                "path": record.get("path") or record.get("url") or record.get("uri"),
                "status": record.get("status"),
                "agent": record.get("user_agent"),
                "host": record.get("host") or record.get("hostname"),
            }
            raw = None
        else:
            raw = str(record).strip()
            match = _COMBINED.match(raw)

            if not match:
                return None

            fields = match.groupdict()
            fields["host"] = None

        status = to_int(fields.get("status"))
        method = (fields.get("method") or "").upper()
        path = str(fields.get("path") or "")
        decoded_path = unquote_plus(path)
        agent = fields.get("agent") or ""

        event = NormalizedEvent(
            event_type="web_request",
            timestamp=parse_timestamp(fields.get("ts")),
            source="web",
            source_ip=clean(fields.get("ip")),
            username=clean(fields.get("user")),
            hostname=clean(fields.get("host")),
            network_protocol="http",
            event_status=str(status) if status is not None else None,
            action=method or None,
            message=(raw or f"{method} {path} {status}")[:4000],
            metadata={
                "method": method,
                "path": path[:2000],
                "status": status,
                "user_agent": agent[:500] or None,
            },
        )

        if status is not None and status >= 400:
            event.outcome = "failure"

        if method == "POST" and LOGIN_PATH.search(path) and status is not None:
            if status in (401, 403):
                event.event_type = "authentication_failure"
                event.action = "logon"
                event.outcome = "failure"
                event.severity = 2
            elif status in (302, 303):
                # Login forms usually redirect after a successful login.
                event.event_type = "authentication_success"
                event.action = "logon"
                event.outcome = "success"

        for rule, title, severity, technique, pattern in WEB_ATTACKS:
            if pattern.search(decoded_path) or pattern.search(agent):
                event.event_type = "web_attack"
                event.severity = severity
                event.signal = Signal(
                    rule=f"web:{rule}",
                    title=f"{title} from {event.source_ip}",
                    severity=severity,
                    mitre_techniques=[technique],
                )
                return event

        if SCANNER_AGENTS.search(agent):
            event.event_type = "web_scan"
            event.severity = 3
            event.signal = Signal(
                rule="web:scanner",
                title=f"Web vulnerability scanner detected from {event.source_ip}",
                severity=3,
                mitre_techniques=["T1595"],
            )

        return event


adapter_registry.register(WebAccessLogAdapter())
