from dataclasses import dataclass

@dataclass
class SystemActor:
    """Represents SEER during automated response execution."""

    id: None
    organization_id: int
    role: str = "SYSTEM"