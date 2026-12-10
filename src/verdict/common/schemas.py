from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class Event(BaseModel):
    event_id: str | None = None  # canonical ID, assigned once at ingestion
    ts: datetime
    host: str
    user: str | None = None
    source: Literal["wazuh", "sysmon", "suricata", "other"]
    rule_id: str | None = None
    mitre_technique: str | None = None
    raw: dict


class Incident(BaseModel):
    incident_id: str
    events: list[Event]
    summary: str | None = None
    ttp_matches: list[str] = []
    apt_candidate: str | None = None
    apt_confidence: float = 0.0
    evidence_sufficient: bool = False
    needs_layer2: bool = False
    uncertainty_note: str | None = None


class Control(BaseModel):
    action: str
    target: str
    containment: float = Field(ge=0, le=1)
    business_impact: float = Field(ge=0, le=1)
    score: float | None = None
    requires_approval: bool = True
    dry_run: bool = True
