from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

# Matches timezone offsets like +0000 or -0400 at the end of ISO-8601 strings (for Python 3.10 compatibility).
_TZ_OFFSET_NO_COLON_RE = re.compile(r"([+-]\d{2})(\d{2})$")

# Runtime-enforced mirror of FeedbackRecord.feedback_type's Literal.
FEEDBACK_TYPES: tuple[str, ...] = ("analyst_review", "verification")


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def parse_timestamp(value: datetime | str) -> datetime:
    """Parse a datetime object or ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        normalized = value.strip()
        if not normalized:
            raise ValueError("Timestamp string cannot be empty")
        if normalized.endswith(("Z", "z")):
            normalized = normalized[:-1] + "+00:00"
        # Normalize '+0000' -> '+00:00' so Python 3.10's fromisoformat parses it reliably.
        normalized = _TZ_OFFSET_NO_COLON_RE.sub(r"\1:\2", normalized)
        dt = datetime.fromisoformat(normalized)
    else:
        raise TypeError(f"Unsupported timestamp type: {type(value).__name__}")

    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def extract_event_id(event: Any) -> str | None:
    """Extract a non-empty string event identifier from an event dict."""
    if not isinstance(event, dict):
        return None
    for key in ("event_id", "id", "_id"):
        val = event.get(key)
        if isinstance(val, str):
            cleaned = val.strip()
            if cleaned:
                return cleaned
    return None


class _InvalidConfidenceType(TypeError, ValueError):
    """Compatibility exception for invalid confidence types."""


def _validate_confidence(value: float, field_name: str = "confidence") -> float:
    """Ensure confidence is a finite float within [0.0, 1.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _InvalidConfidenceType(f"{field_name} must be a number, got {value!r}")
    numeric = float(value)
    if math.isnan(numeric) or math.isinf(numeric) or not 0.0 <= numeric <= 1.0:
        raise ValueError(f"{field_name} must be a finite number between 0.0 and 1.0, got {value!r}")
    return numeric


@dataclass(frozen=True)
class TimelineEntry:
    """Represents one chronological step in an attack timeline grounded in real events."""

    timestamp: datetime
    host: str
    description: str
    event_ids: list[str] = field(default_factory=list)
    technique_id: str | None = None
    source: str | None = None
    is_benign_noise: bool = False


@dataclass(frozen=True)
class TTPMatch:
    """Represents a MITRE ATT&CK technique match supported by observed event IDs."""

    technique_id: str
    technique_name: str
    supporting_event_ids: list[str] = field(default_factory=list)
    tactic: str | None = None
    confidence: float = 0.5

    def __post_init__(self) -> None:
        validated = _validate_confidence(self.confidence, "confidence")
        object.__setattr__(self, "confidence", validated)


@dataclass(frozen=True)
class CandidateControl:
    """Represents a defensive control proposed from Layer 1 evidence."""

    control_id: str
    name: str
    target_host: str
    rationale: str
    clear_to_apply: bool = False
    confidence: float = 0.5

    def __post_init__(self) -> None:
        validated = _validate_confidence(self.confidence, "confidence")
        object.__setattr__(self, "confidence", validated)


@dataclass
class SufficiencyResult:
    """Result of checking whether Layer 1 has enough evidence or must stop/declare uncertainty."""

    evidence_sufficient: bool
    iterations_used: int
    max_iterations: int
    limit_reached: bool
    remaining_gaps: list[str] = field(default_factory=list)
    declared_uncertainties: list[str] = field(default_factory=list)
    should_continue_loop: bool = False


@dataclass
class AuditEntry:
    """Single step recorded in the Layer 1 audit trail for traceability and analyst review."""

    step: str
    detail: str
    timestamp: str = field(default_factory=utc_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FeedbackRecord:
    """Captures SOC analyst review feedback or Layer 3 verification feedback for Layer 1 / Shared store."""

    incident_id: str
    feedback_type: Literal["analyst_review", "verification"]
    verdict: str
    notes: str
    reviewer: str = "soc_analyst"
    confirmed_techniques: list[str] = field(default_factory=list)
    approved_controls: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass
class PerceptionOutput:
    """Final handoff object produced at the completion of Layer 1 (Perception)."""

    incident_id: str
    hosts: list[str]
    summary: str
    timeline: list[TimelineEntry]
    ttp_matches: list[TTPMatch]
    evidence_sufficient: bool
    iterations_used: int
    max_iterations: int
    declared_uncertainties: list[str]
    candidate_controls: list[CandidateControl]
    controls_clear: bool
    route_to: Literal["layer_3", "layer_2"]
    audit_trail: list[dict[str, Any]]
    context_refs: list[str] = field(default_factory=list)
    prior_confirmed_techniques: list[str] = field(default_factory=list)
    clarity_confidence: float = 0.0
    clarity_components: dict[str, float] = field(default_factory=dict)


class EvidenceFetcher(Protocol):
    """Protocol for fetching additional evidence during bounded sufficiency iterations."""

    def fetch_missing_evidence(
        self,
        incident_id: str,
        hosts: list[str],
        missing_evidence: list[str],
        iteration: int,
    ) -> dict[str, Any]:
        """Return new events, pivoted hosts, hints, or gap updates."""
        ...


class SharedStoreUpdater(Protocol):
    """Protocol for persisting feedback in the Shared store."""

    def record_feedback(self, feedback: FeedbackRecord) -> None:
        """Persist a feedback record so future runs can learn from it."""
        ...


class SharedStoreReader(Protocol):
    """Optional read protocol allowing Layer 1 to retrieve prior feedback/techniques."""

    def get_confirmed_techniques(self, incident_id: str | None = None) -> list[str]:
        """Return confirmed ATT&CK technique IDs from prior feedback."""
        ...