"""
Sending a message by email or text.

Each sender returns None when it worked, or a short sentence explaining
what went wrong. The reason is shown to the organization's admin and
stored in the delivery log, so a wrong password or an unapproved sender
id is visible rather than silent.

Nothing here knows what an alert is. It takes a destination and some
text, which keeps the decision of what is worth sending in one place.
"""

import json
import logging
import smtplib
import ssl
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

from app.core import notification_config as config

logger = logging.getLogger(__name__)


def send_email(to: str, subject: str, body: str) -> str | None:
    if not config.EMAIL_ENABLED:
        return "Email is not configured on this SEER server."

    message = EmailMessage()
    message["From"] = config.SMTP_FROM
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)

    try:
        if config.SMTP_USE_SSL:
            server = smtplib.SMTP_SSL(
                config.SMTP_HOST,
                config.SMTP_PORT,
                timeout=config.SMTP_TIMEOUT,
                context=ssl.create_default_context(),
            )
        else:
            server = smtplib.SMTP(
                config.SMTP_HOST,
                config.SMTP_PORT,
                timeout=config.SMTP_TIMEOUT,
            )

        with server:
            if not config.SMTP_USE_SSL:
                # Most providers on port 587 require this, and without it
                # the password would cross the network in the clear.
                server.starttls(context=ssl.create_default_context())

            if config.SMTP_USERNAME:
                server.login(config.SMTP_USERNAME, config.SMTP_PASSWORD)

            server.send_message(message)

    except smtplib.SMTPAuthenticationError:
        return "The mail server rejected SEER's username or password."
    except smtplib.SMTPRecipientsRefused:
        return f"The mail server refused the address {to}."
    except (smtplib.SMTPException, OSError) as exc:
        return f"Could not reach the mail server ({type(exc).__name__})."

    return None


def _post(url: str, data: bytes, headers: dict) -> tuple[int, str]:
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")

    with urllib.request.urlopen(request, timeout=config.SMS_TIMEOUT) as response:
        return response.status, response.read(4096).decode("utf-8", "replace")


def _send_termii(to: str, text: str) -> str | None:
    """Termii, a Nigerian gateway. Takes JSON and the key in the body."""

    url = (config.SMS_BASE_URL or "https://api.ng.termii.com") + "/api/sms/send"
    body = json.dumps(
        {
            "to": to,
            "from": config.SMS_SENDER,
            "sms": text,
            "type": "plain",
            "channel": "generic",
            "api_key": config.SMS_API_KEY,
        }
    ).encode()

    status, reply = _post(url, body, {"Content-Type": "application/json"})

    if status >= 300:
        return f"The SMS gateway returned HTTP {status}: {reply[:200]}"

    return None


def _send_africastalking(to: str, text: str) -> str | None:
    """Africa's Talking. Form-encoded, with the key in a header."""

    url = (
        config.SMS_BASE_URL or "https://api.africastalking.com"
    ) + "/version1/messaging"
    body = urllib.parse.urlencode(
        {
            "username": config.SMS_USERNAME,
            "to": to,
            "message": text,
            "from": config.SMS_SENDER,
        }
    ).encode()

    status, reply = _post(
        url,
        body,
        {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "apiKey": config.SMS_API_KEY,
        },
    )

    if status >= 300:
        return f"The SMS gateway returned HTTP {status}: {reply[:200]}"

    return None


def _send_generic(to: str, text: str) -> str | None:
    """
    Any gateway that accepts {"to": ..., "message": ...} with a bearer
    token. Covers in-house gateways and most resellers without needing
    code for each one.
    """

    if not config.SMS_BASE_URL:
        return "SMS_BASE_URL is not set, so SEER does not know where to send."

    body = json.dumps({"to": to, "message": text, "from": config.SMS_SENDER}).encode()

    status, reply = _post(
        config.SMS_BASE_URL,
        body,
        {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {config.SMS_API_KEY}",
        },
    )

    if status >= 300:
        return f"The SMS gateway returned HTTP {status}: {reply[:200]}"

    return None


SMS_PROVIDERS = {
    "termii": _send_termii,
    "africastalking": _send_africastalking,
    "generic": _send_generic,
}


def send_sms(to: str, text: str) -> str | None:
    if not config.SMS_ENABLED:
        return "Text messaging is not configured on this SEER server."

    sender = SMS_PROVIDERS.get(config.SMS_PROVIDER)

    if sender is None:
        return (
            f"SMS_PROVIDER is set to {config.SMS_PROVIDER!r}, which SEER does "
            f"not know. Choose one of: {', '.join(sorted(SMS_PROVIDERS))}."
        )

    try:
        return sender(to, text)
    except urllib.error.HTTPError as exc:
        return f"The SMS gateway returned HTTP {exc.code}."
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return f"Could not reach the SMS gateway ({type(exc).__name__})."
    except Exception as exc:
        logger.exception("Sending a text message failed")
        return f"Sending failed ({type(exc).__name__})."
