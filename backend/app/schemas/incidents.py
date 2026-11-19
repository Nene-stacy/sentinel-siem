
from typing import Literal

from pydantic import BaseModel, Field

Priority = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    description: str = ""
    severity: int = Field(default=1, ge=0, le=10)
    priority: Priority = "MEDIUM"
    assigned_to: int | None = None
    alert_ids: list[int] = Field(default_factory=list)

class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = None
    severity: int | None = Field(default=None, ge=0, le=10)
    priority: Priority | None = None

class IncidentAssignment(BaseModel):
    # Explicit null means the incident should be unassigned.
    assigned_to: int | None

class IncidentStatusUpdate(BaseModel):
    status: Literal[
        "OPEN",
        "INVESTIGATING",
        "MONITORING",
        "CONTAINED",
        "RESOLVED",
        "CLOSED",
    ]
    resolution: Literal[
        "TRUE_POSITIVE",
        "FALSE_POSITIVE",
        "BENIGN_ACTIVITY",
        "DUPLICATE",
        "ACCEPTED_RISK",
        "OTHER",
    ] | None = None

    resolution_notes: str | None = Field(
        default=None,
        max_length=5000,
    )