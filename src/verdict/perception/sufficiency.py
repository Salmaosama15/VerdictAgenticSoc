from __future__ import annotations

from verdict.perception.schemas import SufficiencyResult


def normalize_gaps(missing_evidence: list[str] | None) -> list[str]:
    """Return deduplicated, non-empty missing-evidence gap descriptions."""
    if not missing_evidence:
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in missing_evidence:
        if isinstance(item, str):
            text = item.strip()
            key = text.lower()
            if text and key not in seen:
                seen.add(key)
                cleaned.append(text)
    return cleaned


def evaluate_sufficiency(
    missing_evidence: list[str] | None,
    iterations_used: int,
    max_iterations: int = 3,
    stalled_no_new_evidence: bool = False,
) -> SufficiencyResult:
    """
    Evaluate whether evidence is sufficient or whether Layer 1 must loop or stop.

    - If `max_iterations` is negative, raise ValueError.
    - If there are no remaining gaps and not stalled, evidence is sufficient and loop stops.
    - If gaps remain and `iterations_used < max_iterations` and not stalled, allow another loop.
    - If `iterations_used >= max_iterations` (or stalled) with remaining gaps, stop looping
      and explicitly declare uncertainties (`evidence_sufficient = False`).
    """
    if max_iterations < 0:
        raise ValueError(f"max_iterations must be >= 0, got {max_iterations}")
    if iterations_used < 0:
        raise ValueError(f"iterations_used must be >= 0, got {iterations_used}")

    gaps = normalize_gaps(missing_evidence)

    if not gaps:
        return SufficiencyResult(
            evidence_sufficient=True,
            iterations_used=iterations_used,
            max_iterations=max_iterations,
            limit_reached=iterations_used >= max_iterations,
            remaining_gaps=[],
            declared_uncertainties=[],
            should_continue_loop=False,
        )

    limit_reached = iterations_used >= max_iterations

    if not limit_reached and not stalled_no_new_evidence:
        return SufficiencyResult(
            evidence_sufficient=False,
            iterations_used=iterations_used,
            max_iterations=max_iterations,
            limit_reached=False,
            remaining_gaps=gaps,
            declared_uncertainties=[],
            should_continue_loop=True,
        )

    stop_reason = (
        f"Retry limit reached ({iterations_used}/{max_iterations} iterations)"
        if limit_reached
        else "Evidence collection stalled without new telemetry"
    )
    uncertainties = [
        f"{stop_reason}; unresolved evidence gap: {gap}" for gap in gaps
    ]

    return SufficiencyResult(
        evidence_sufficient=False,
        iterations_used=iterations_used,
        max_iterations=max_iterations,
        limit_reached=limit_reached,
        remaining_gaps=gaps,
        declared_uncertainties=uncertainties,
        should_continue_loop=False,
    )