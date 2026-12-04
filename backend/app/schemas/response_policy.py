from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ResponsePolicyCreate(BaseModel):
    """
    Lets an organization opt in to an automated response.

    rule_name "*" matches every rule. Policies start disabled.
    """

    action_name: str = Field(min_length=2, max_length=100)
    rule_name: str = Field(default="*", min_length=1, max_length=150)
    enabled: bool = False
    auto_execute: bool = False
    minimum_severity: int = Field(default=4, ge=1, le=5)
    parameters: dict[str, Any] = Field(default_factory=dict)


class ResponsePolicyUpdate(BaseModel):
    enabled: bool | None = None
    auto_execute: bool | None = None
    minimum_severity: int | None = Field(default=None, ge=1, le=5)
    parameters: dict[str, Any] | None = None


class ResponsePolicyRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: int
    action_name: str
    rule_name: str
    enabled: bool
    auto_execute: bool
    minimum_severity: int
    parameters: dict[str, Any]
    requires_human_approval: bool = False
    created_at: datetime
    updated_at: datetime


class IntegrationConfigCreate(BaseModel):
    """Outbound integration SEER uses to carry out responses."""

    provider: str = Field(pattern="^(wazuh|webhook)$")
    name: str = Field(min_length=1, max_length=100)
    base_url: str = Field(min_length=8, max_length=500)
    username: str | None = Field(default=None, max_length=255)
    # Write-only: never returned by the API.
    secret: str | None = Field(default=None, max_length=4000)
    verify_tls: bool = True


class IntegrationConfigRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    provider: str
    name: str
    base_url: str
    username: str | None
    has_secret: bool
    verify_tls: bool
    is_active: bool
    created_at: datetime
    updated_at: datetime


class IntegrationTestResult(BaseModel):
    success: bool
    message: str
