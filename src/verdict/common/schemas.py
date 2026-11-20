from pydantic import BaseModel, Field
from typing import Optional, Literal
from datetime import datetime


class Event(BaseModel):
    ts: datetime
    host: str
    user: Optional[str] = None
    source: Literal["wazuh", "sysmon", "suricata", "other"]
    rule_id: Optional[str] = None
    mitre_technique: Optional[str] = None
    raw: dict


class Incident(BaseModel):
    incident_id: str
    events: list[Event]
    summary: Optional[str] = None
    ttp_matches: list[str] = []
    apt_candidate: Optional[str] = None
    apt_confidence: float = 0.0
    evidence_sufficient: bool = False
    needs_layer2: bool = False
    uncertainty_note: Optional[str] = None


class Control(BaseModel):
    action: str
    target: str
    containment: float = Field(ge=0, le=1)
    business_impact: float = Field(ge=0, le=1)
    score: Optional[float] = None
    requires_approval: bool = True
    dry_run: bool = True
