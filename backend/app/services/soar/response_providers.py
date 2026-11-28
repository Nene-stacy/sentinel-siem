
"""
SEER response provider registry.

A SEER action can be executed by different external
providers without making the action registry provider-specific.
"""

from dataclasses import dataclass, field
from typing import Any, Protocol

@dataclass
class ProviderResult:
    success: bool
    provider: str
    action: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

class ResponseProvider(Protocol):
    """Contract every response integration must implement."""

    name: str

    def supports(self, action: str) -> bool:
        ...

    def execute(
        self,
        action: str,
        parameters: dict[str, Any],
        credentials: dict[str, Any],
    ) -> ProviderResult:
        ...

class ResponseProviderRegistry:
    """Finds providers capable of executing a SEER action."""

    def __init__(self):
        self._providers: dict[str, ResponseProvider] = {}

    def register(self, provider: ResponseProvider) -> None:
        if provider.name in self._providers:
            raise ValueError(
                f"Response provider already registered: {provider.name}"
            )

        self._providers[provider.name] = provider

    def get(self, name: str) -> ResponseProvider:
        provider = self._providers.get(name)

        if provider is None:
            raise ValueError(
                f"Unknown response provider: {name}"
            )

        return provider

    def available_for(self, action: str) -> list[str]:
        return [
            name
            for name, provider in self._providers.items()
            if provider.supports(action)
        ]

response_providers = ResponseProviderRegistry()