"""
Email security events.

Accepts JSON records from mail gateways and email platforms. Field
names from Microsoft 365 message trace / Defender for Office 365
(SenderAddress, RecipientAddress, FromIP, Status, ThreatTypes) and
common gateway exports (from, to, sender_ip, verdict, spf, dkim,
dmarc) are recognized.
"""

from typing import Any

from app.services.ingestion.base import (
    NormalizedEvent,
    Signal,
    adapter_registry,
    clean,
)
from app.services.ingestion.timestamps import parse_timestamp


BLOCKED_WORDS = ("block", "reject", "quarantin", "drop", "failed", "filtered")
PHISH_WORDS = ("phish", "malware", "virus", "spoof", "impersonat", "bec")


def _get(record: dict, *keys: str) -> Any:
    lowered = {str(k).lower(): v for k, v in record.items()}

    for key in keys:
        value = lowered.get(key.lower())

        if value not in (None, "", []):
            return value

    return None


class EmailSecurityAdapter:
    name = "email"
    description = (
        "Email gateway / Microsoft 365 / Google Workspace mail events as "
        "JSON (sender, recipient, sender IP, verdict, SPF/DKIM/DMARC)."
    )
    input_format = "json"

    def parse(self, record: Any) -> NormalizedEvent | None:
        if not isinstance(record, dict):
            return None

        sender = clean(_get(record, "SenderAddress", "sender", "from", "mail_from"))
        recipient = _get(record, "RecipientAddress", "recipient", "to", "rcpt_to")

        if isinstance(recipient, list):
            recipient = ", ".join(str(item) for item in recipient[:20])

        if sender is None and recipient is None:
            return None

        verdict = " ".join(
            str(value).lower()
            for value in (
                _get(record, "verdict", "action", "disposition"),
                _get(record, "Status", "delivery_status"),
                _get(record, "ThreatTypes", "threat", "threat_type", "classification"),
            )
            if value
        )

        dmarc = str(_get(record, "dmarc", "dmarc_result") or "").lower()
        spf = str(_get(record, "spf", "spf_result") or "").lower()
        dkim = str(_get(record, "dkim", "dkim_result") or "").lower()

        blocked = any(word in verdict for word in BLOCKED_WORDS)

        event = NormalizedEvent(
            event_type="email_blocked" if blocked else "email_delivered",
            timestamp=parse_timestamp(
                _get(record, "Received", "timestamp", "date", "@timestamp")
            ),
            source="email",
            source_ip=clean(_get(record, "FromIP", "sender_ip", "client_ip", "ip")),
            username=clean(str(recipient)) if recipient else None,
            message=clean(_get(record, "Subject", "subject")),
            outcome="failure" if blocked else "success",
            event_status=verdict or None,
            metadata={
                "sender": sender,
                "recipient": recipient,
                "subject": clean(_get(record, "Subject", "subject")),
                "message_id": clean(_get(record, "MessageId", "message_id")),
                "spf": spf or None,
                "dkim": dkim or None,
                "dmarc": dmarc or None,
                "verdict": verdict or None,
            },
            external_id=clean(_get(record, "MessageTraceId", "MessageId", "message_id")),
        )

        if any(word in verdict for word in PHISH_WORDS):
            event.event_type = "phishing_detected"
            event.severity = 3 if blocked else 5
            event.signal = Signal(
                rule="email:phishing" if not blocked else "email:phishing_blocked",
                title=(
                    f"{'Blocked' if blocked else 'Delivered'} malicious email "
                    f"from {sender} to {recipient}"
                )[:255],
                severity=event.severity,
                mitre_techniques=["T1566"],
            )

        elif "quarantin" in verdict:
            # Message trace (e.g. Microsoft 365) reports the delivery
            # status, not the threat verdict. A quarantine is still worth
            # a low-severity alert, grouped per sender.
            event.severity = 2
            event.signal = Signal(
                rule="email:quarantined",
                title=f"Email from {sender} quarantined"[:255],
                severity=2,
                mitre_techniques=["T1566"],
            )

        elif "fail" in dmarc and not blocked:
            event.event_type = "email_spoofing_suspected"
            event.severity = 3
            event.signal = Signal(
                rule="email:dmarc_fail_delivered",
                title=f"Email failing DMARC delivered from {sender}"[:255],
                severity=3,
                mitre_techniques=["T1566", "T1656"],
            )

        return event


adapter_registry.register(EmailSecurityAdapter())
