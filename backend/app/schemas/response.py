from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

class ResponseRequestCreate(BaseModel):
    """Information an analyst provides when requesting a response."""

    alert_id: int
    incident_id: int | None = None
    action_name: str = Field(min_length=2, max_length=100)
    parameters: dict[str, Any] = Field(default_factory=dict)

class ResponseDecisionCreate(BaseModel):
    """Approval or rejection decision from an authorized reviewer."""

    decision: Literal["APPROVED", "REJECTED"]
    comments: str | None = Field(default=None, max_length=2000)
    # Approving a containment action normally means "do it now".
    execute_now: bool = True

class ResponseActionRead(BaseModel):
    """Response information returned to the API consumer."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: int
    alert_id: int
    incident_id: int | None
    action_name: str
    source: str
    status: str
    parameters: dict[str, Any]
    requested_by: int | None
    approved_by: int | None
    execution_result: dict[str, Any] | None
    error_message: str | None
    requested_at: datetime
    approved_at: datetime | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime