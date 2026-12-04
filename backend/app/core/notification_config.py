"""
Settings for reaching people by email and text message.

SEER is for organizations with no security team, so a finding that nobody
sees is a finding that did nothing. These are read once at import; an
unset SMTP host simply means email is off, and SEER carries on.
"""

import os


def _flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes")


# ---- Email ----------------------------------------------------------------

SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "").strip()
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")

# Who the message appears to come from. Many providers reject a From
# address they do not own, so this usually matches the SMTP account.
SMTP_FROM = os.getenv("SMTP_FROM", "").strip() or SMTP_USERNAME

# Port 465 speaks TLS from the first byte; 587 upgrades with STARTTLS.
SMTP_USE_SSL = _flag("SMTP_USE_SSL", "false")
SMTP_TIMEOUT = int(os.getenv("SMTP_TIMEOUT", "20"))

EMAIL_ENABLED = bool(SMTP_HOST and SMTP_FROM)


# ---- Text messages --------------------------------------------------------

# Which gateway to use: termii, africastalking, generic, or none.
# "generic" posts {"to": ..., "message": ...} to SMS_BASE_URL with the key
# as a bearer token, which suits an in-house or reseller gateway.
SMS_PROVIDER = os.getenv("SMS_PROVIDER", "none").strip().lower()

SMS_API_KEY = os.getenv("SMS_API_KEY", "").strip()

# The sender id the gateway has approved for your account.
SMS_SENDER = os.getenv("SMS_SENDER", "SEER").strip()

# Africa's Talking identifies the account by username as well as key.
SMS_USERNAME = os.getenv("SMS_USERNAME", "").strip()

SMS_BASE_URL = os.getenv("SMS_BASE_URL", "").strip()
SMS_TIMEOUT = int(os.getenv("SMS_TIMEOUT", "20"))

SMS_ENABLED = SMS_PROVIDER not in ("", "none") and bool(SMS_API_KEY)


# ---- What is worth telling someone about ----------------------------------

# Severity 3 is Medium. Anything below that is noise on a busy server, and
# a product that pages people about noise gets muted. This governs who is
# contacted, not what SEER looks at.
DEFAULT_MINIMUM_SEVERITY = int(os.getenv("NOTIFY_MINIMUM_SEVERITY", "3"))

# Every alert is read by the local model, so no alert ever reaches a person
# without SEER's own reading of it. That is the whole point for a team with
# no analyst: the alert and the advice arrive together.
#
# The model is small and runs outside the request, but on a very busy
# server this is the setting to raise if the backlog grows.
AI_MINIMUM_SEVERITY = int(os.getenv("AI_MINIMUM_SEVERITY", "1"))

# A cap per recipient per hour, so a storm of alerts cannot turn into a
# storm of messages. Further findings stay in the dashboard.
MAX_MESSAGES_PER_HOUR = int(os.getenv("NOTIFY_MAX_PER_HOUR", "12"))

# How SEER refers to itself, and the address people open to act.
PUBLIC_URL = os.getenv("SEER_PUBLIC_URL", "").strip().rstrip("/")
