"""
Webhook notification provider.

Posts a JSON message to an organization's webhook, for example a
Slack or Mattermost incoming webhook or a custom SOC chat bot.
The payload carries a Slack-compatible "text" field plus structured
fields for receivers that want them.
"""

from typing import Any, Callable

import requests

from app.services.soar.response_providers import (
    ProviderResult,
    response_providers,
)


REQUEST_TIMEOUT_SECONDS = 10


class WebhookNotificationProvider:
    name = "webhook"

    def __init__(
        self,
        session_factory: Callable[[], requests.Session] = requests.Session,
    ):
        self._session_factory = session_factory

    def supports(self, action: str) -> bool:
        return action == "notify"

    def execute(
        self,
        action: str,
        parameters: dict[str, Any],
        credentials: dict[str, Any],
    ) -> ProviderResult:
        if not self.supports(action):
            return ProviderResult(
                False,
                self.name,
                action,
                f"Webhooks do not support the {action} action.",
            )

        headers = {"Content-Type": "application/json"}

        # An optional secret is sent as a bearer token for receivers
        # that authenticate incoming requests.
        if credentials.get("secret"):
            headers["Authorization"] = f"Bearer {credentials['secret']}"

        payload = {
            "text": parameters.get("text", ""),
            "seer": parameters.get("context", {}),
        }

        try:
            with self._session_factory() as session:
                session.verify = bool(credentials.get("verify_tls", True))
                response = session.post(
                    credentials["base_url"],
                    json=payload,
                    headers=headers,
                    timeout=REQUEST_TIMEOUT_SECONDS,
                )

        except requests.RequestException as exc:
            return ProviderResult(
                False,
                self.name,
                action,
                f"Could not reach the webhook ({type(exc).__name__}).",
            )

        if response.status_code >= 400:
            return ProviderResult(
                False,
                self.name,
                action,
                f"The webhook returned HTTP {response.status_code}.",
            )

        return ProviderResult(
            True,
            self.name,
            action,
            "Notification delivered.",
            {"http_status": response.status_code},
        )


webhook_provider = WebhookNotificationProvider()
response_providers.register(webhook_provider)
