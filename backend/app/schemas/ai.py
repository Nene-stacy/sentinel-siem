
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class RecommendedAction(BaseModel):
    action_type: Literal[
        "investigate",
        "enrich",
        "notify",
        "collect_forensics",
        "isolate_host",
        "block_ip",
        "disable_account",
        "no_action",
        "other",
    ]
    description: str = Field(min_length=3, max_length=500)
    rationale: str = Field(min_length=3, max_length=1000)

    risk_level: Literal[
        "low",
        "medium",
        "high",
        "critical",
    ]
class AIAnalysisResult(BaseModel):
    summary: str = Field(min_length=10, max_length=2000)

    assessment: Literal[
        "benign",
        "suspicious",
        "likely_malicious",
        "malicious",
        "inconclusive",

    ]
    confidence: float = Field(ge=0, le=1)
    severity_assessment: int = Field(ge=1, le=5)
    evidence: list[str] = Field(
        default_factory=list,
        max_length=15,
    )

    recommended_actions: list[RecommendedAction] = Field(
        default_factory=list,
        max_length=10,
    )

    limitations: list[str] = Field(
        default_factory=list,
        max_length=10,
    )

class AIAlertAnalysisResponse(BaseModel):
    alert_id: int
    alert_category: Literal[
        "compliance",
        "authentication",
        "malware",
        "network",
        "endpoint",
        "other",
    ]
    model: str
    analyzed_at: datetime
    analysis: AIAnalysisResult
