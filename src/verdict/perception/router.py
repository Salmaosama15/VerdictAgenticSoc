from __future__ import annotations

import math
from collections.abc import Callable

from verdict.perception.schemas import (
    FEEDBACK_TYPES,
    CandidateControl,
    FeedbackRecord,
    SharedStoreReader,
    SharedStoreUpdater,
)

# Only these analyst verdicts count as "confirming" a technique when reading feedback back.
CONFIRMING_VERDICTS: frozenset[str] = frozenset({"true_positive"})


class _InvalidThresholdType(TypeError, ValueError):
    """Compatibility exception for invalid threshold types."""


def validate_clarity_threshold(min_clarity_confidence: float) -> float:
    """Validate that min_clarity_confidence is a finite float in [0.0, 1.0]."""
    if isinstance(min_clarity_confidence, bool) or not isinstance(min_clarity_confidence, (int, float)):
        raise _InvalidThresholdType(
            f"min_clarity_confidence must be a number, got {min_clarity_confidence!r}"
        )
    val = float(min_clarity_confidence)
    if math.isnan(val) or math.isinf(val) or not 0.0 <= val <= 1.0:
        raise ValueError(
            f"min_clarity_confidence must be between 0.0 and 1.0, got {min_clarity_confidence!r}"
        )
    return val


def filter_clear_controls(
    candidate_controls: list[CandidateControl],
    min_clarity_confidence: float = 0.7,
) -> list[CandidateControl]:
    """Return candidate controls that are marked clear_to_apply and meet confidence threshold."""
    threshold = validate_clarity_threshold(min_clarity_confidence)
    return [
        ctrl
        for ctrl in candidate_controls
        if ctrl.clear_to_apply and ctrl.confidence >= threshold
    ]


def decide_route(
    candidate_controls: list[CandidateControl],
    evidence_sufficient: bool,
    min_clarity_confidence: float = 0.7,
    require_all_controls_clear: bool = False,
) -> tuple[bool, str]:
    """
    Decide routing target from Layer 1:
    - Route to 'layer_3' only when evidence is sufficient, `candidate_controls` is non-empty,
      and either at least one control is clear (default) or every candidate control is clear
      when `require_all_controls_clear=True`.
    - Otherwise route to 'layer_2' (Reasoning: NCE, SSE, RSEM).
    """
    threshold = validate_clarity_threshold(min_clarity_confidence)

    if not evidence_sufficient or not candidate_controls:
        return False, "layer_2"

    clear_controls = filter_clear_controls(candidate_controls, min_clarity_confidence=threshold)
    if not clear_controls:
        return False, "layer_2"

    if require_all_controls_clear and len(clear_controls) != len(candidate_controls):
        return False, "layer_2"

    return True, "layer_3"


def submit_feedback(
    feedback: FeedbackRecord,
    shared_store: SharedStoreUpdater | None = None,
    feedback_log: list[FeedbackRecord] | None = None,
) -> FeedbackRecord:
    """
    Persist SOC analyst review feedback or Layer 3 verification feedback into
    the Shared store (and an in-memory log if provided).

    The Shared store is written first; the local log only records feedback that was actually
    persisted, so a failed write never leaves a phantom record behind.
    """
    if feedback.feedback_type not in FEEDBACK_TYPES:
        raise ValueError(
            f"FeedbackRecord.feedback_type must be one of {FEEDBACK_TYPES}, got {feedback.feedback_type!r}"
        )
    if not feedback.incident_id.strip():
        raise ValueError("FeedbackRecord.incident_id cannot be empty")
    if not feedback.verdict.strip():
        raise ValueError("FeedbackRecord.verdict cannot be empty")

    if shared_store is not None:
        shared_store.record_feedback(feedback)

    if feedback_log is not None:
        feedback_log.append(feedback)

    return feedback


def _normalize_techniques(raw: object, into: list[str]) -> None:
    for tech in raw:  # type: ignore[attr-defined]
        if isinstance(tech, str) and tech.strip():
            norm = tech.strip().upper()
            if norm not in into:
                into.append(norm)


def load_prior_confirmed_techniques(
    shared_store: SharedStoreUpdater | SharedStoreReader | None,
    fallback_feedback: list[FeedbackRecord] | None = None,
    incident_id: str | None = None,
    on_error: Callable[[Exception], None] | None = None,
    on_read: Callable[[str, int, str | None], None] | None = None,
) -> list[str]:
    """
    Read previously confirmed techniques from the Shared store reader (if any) and from locally
    recorded feedback.

    - A failing/malformed store reader never aborts Layer 1: the error is reported through
      `on_error` and the local feedback is still used.
    - Local feedback only counts when it is an analyst_review with a confirming verdict
      (false positives and verification records never "confirm" techniques).
    - Local feedback is scoped to `incident_id` unless it is None.
    """
    techniques: list[str] = []

    if shared_store is not None and hasattr(shared_store, "get_confirmed_techniques"):
        try:
            _normalize_techniques(
                shared_store.get_confirmed_techniques(incident_id=incident_id),  # type: ignore[union-attr]
                techniques,
            )
            if on_read is not None:
                on_read("success", len(techniques), None)
        except Exception as exc:  # noqa: BLE001 - reader is an external dependency
            if on_read is not None:
                on_read("error", 0, type(exc).__name__)
            if on_error is not None:
                on_error(exc)
            techniques = []

    for rec in fallback_feedback or []:
        if incident_id is not None and rec.incident_id != incident_id:
            continue
        if rec.feedback_type != "analyst_review":
            continue
        if rec.verdict.strip().lower() not in CONFIRMING_VERDICTS:
            continue
        _normalize_techniques(rec.confirmed_techniques, techniques)

    return techniques