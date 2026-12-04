"""
Wazuh Active Response provider.

Executes containment on Wazuh agents through the Wazuh manager API:

1. POST /security/user/authenticate   (basic auth -> JWT)
2. PUT  /active-response?agents_list=...  with an active-response
   script such as "!firewall-drop" and the attacker's IP as srcip.

The leading "!" tells Wazuh to run the script by name, so no extra
<command> block is needed in ossec.conf for the built-in scripts.
"""

from typing import Any, Callable

import requests

from app.services.soar.response_providers import (
    ProviderResult,
    response_providers,
)


REQUEST_TIMEOUT_SECONDS = 15

# Only built-in Wazuh blocking scripts may be requested through SEER.
# This stops a policy or analyst from running arbitrary scripts
# (for example restart-wazuh) on endpoints through block_ip.
ALLOWED_BLOCK_COMMANDS = {
    "!firewall-drop",   # Linux iptables / nftables
    "!host-deny",       # Linux /etc/hosts.deny
    "!route-null",      # Linux null route
    "!netsh.exe",       # Windows firewall
    "!route-null.exe",  # Windows null route
    "!pf",              # BSD / macOS packet filter
    "!ipfw",            # FreeBSD / macOS ipfw
    "!npf",             # NetBSD npf
}

DEFAULT_BLOCK_COMMAND = "!firewall-drop"


class WazuhProviderError(Exception):
    """A readable error that never contains credentials."""


class WazuhActiveResponseProvider:
    name = "wazuh"

    _SUPPORTED_ACTIONS = {"block_ip"}

    def __init__(
        self,
        session_factory: Callable[[], requests.Session] = requests.Session,
    ):
        self._session_factory = session_factory

    def supports(self, action: str) -> bool:
        return action in self._SUPPORTED_ACTIONS

    # -----------------------------------------------------
    # Public provider contract
    # -----------------------------------------------------

    def execute(
        self,
        action: str,
        parameters: dict[str, Any],
        credentials: dict[str, Any],
    ) -> ProviderResult:
        if not self.supports(action):
            return ProviderResult(
                success=False,
                provider=self.name,
                action=action,
                message=f"Wazuh does not support the {action} action.",
            )

        try:
            with self._session_factory() as session:
                session.verify = bool(credentials.get("verify_tls", True))
                token = self._authenticate(session, credentials)

                return self._block_ip(
                    session,
                    credentials["base_url"],
                    token,
                    parameters,
                )

        except WazuhProviderError as exc:
            return ProviderResult(
                success=False,
                provider=self.name,
                action=action,
                message=str(exc),
            )

        except requests.RequestException as exc:
            # Report the failure type only. Request exceptions can
            # include URLs and headers we do not want in the database.
            return ProviderResult(
                success=False,
                provider=self.name,
                action=action,
                message=(
                    "Could not reach the Wazuh manager API "
                    f"({type(exc).__name__})."
                ),
            )

    def test_connection(
        self,
        credentials: dict[str, Any],
    ) -> ProviderResult:
        """Check that SEER can authenticate to the Wazuh API."""

        try:
            with self._session_factory() as session:
                session.verify = bool(credentials.get("verify_tls", True))
                self._authenticate(session, credentials)

        except WazuhProviderError as exc:
            return ProviderResult(False, self.name, "test", str(exc))

        except requests.RequestException as exc:
            return ProviderResult(
                False,
                self.name,
                "test",
                "Could not reach the Wazuh manager API "
                f"({type(exc).__name__}).",
            )

        return ProviderResult(
            True,
            self.name,
            "test",
            "Authenticated to the Wazuh manager API.",
        )

    # -----------------------------------------------------
    # Wazuh API calls
    # -----------------------------------------------------

    def _authenticate(
        self,
        session: requests.Session,
        credentials: dict[str, Any],
    ) -> str:
        username = credentials.get("username")
        password = credentials.get("secret")

        if not username or not password:
            raise WazuhProviderError(
                "The Wazuh integration needs an API username and password."
            )

        response = session.post(
            f"{credentials['base_url']}/security/user/authenticate",
            auth=(username, password),
            timeout=REQUEST_TIMEOUT_SECONDS,
        )

        if response.status_code == 401:
            raise WazuhProviderError(
                "The Wazuh API rejected the configured credentials."
            )

        if response.status_code >= 400:
            raise WazuhProviderError(
                f"Wazuh authentication failed (HTTP {response.status_code})."
            )

        try:
            token = response.json()["data"]["token"]
        except (ValueError, KeyError, TypeError) as exc:
            raise WazuhProviderError(
                "Wazuh returned an unexpected authentication response."
            ) from exc

        if not token:
            raise WazuhProviderError("Wazuh returned an empty token.")

        return token

    def _block_ip(
        self,
        session: requests.Session,
        base_url: str,
        token: str,
        parameters: dict[str, Any],
    ) -> ProviderResult:
        ip = parameters.get("ip")
        agent_ids = parameters.get("agent_ids") or []
        command = parameters.get("command") or DEFAULT_BLOCK_COMMAND

        if not ip:
            raise WazuhProviderError("No IP address was supplied.")

        if command not in ALLOWED_BLOCK_COMMANDS:
            raise WazuhProviderError(
                f"The active-response command {command!r} is not allowed."
            )

        if not agent_ids:
            raise WazuhProviderError(
                "No Wazuh agent was selected to enforce the block."
            )

        query = {}

        # Omitting agents_list targets every agent, so we only do it
        # when a policy explicitly asks for "all".
        if agent_ids != ["all"]:
            query["agents_list"] = ",".join(agent_ids)

        response = session.put(
            f"{base_url}/active-response",
            params=query,
            headers={"Authorization": f"Bearer {token}"},
            json={
                "command": command,
                "alert": {"data": {"srcip": ip}},
            },
            timeout=REQUEST_TIMEOUT_SECONDS,
        )

        try:
            body = response.json()
        except ValueError:
            body = {}

        if response.status_code >= 400:
            detail = body.get("detail") or body.get("title") or ""
            raise WazuhProviderError(
                f"Wazuh rejected the active response "
                f"(HTTP {response.status_code}). {detail}".strip()
            )

        data = body.get("data") or {}
        affected = data.get("affected_items") or []
        failed = data.get("failed_items") or []

        details = {
            "ip": ip,
            "command": command,
            "requested_agents": agent_ids,
            "affected_agents": affected,
            "failed_agents": failed,
            "wazuh_message": body.get("message"),
        }

        if not affected:
            return ProviderResult(
                success=False,
                provider=self.name,
                action="block_ip",
                message=(
                    "Wazuh did not apply the block on any agent. "
                    "Check that the agents are active."
                ),
                details=details,
            )

        message = f"Blocked {ip} on {len(affected)} Wazuh agent(s)."

        if failed:
            message += f" {len(failed)} agent(s) failed."

        return ProviderResult(
            success=True,
            provider=self.name,
            action="block_ip",
            message=message,
            details=details,
        )


wazuh_provider = WazuhActiveResponseProvider()
response_providers.register(wazuh_provider)
