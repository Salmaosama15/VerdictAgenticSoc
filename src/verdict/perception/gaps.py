"""Evidence-gap helpers shared by enrichment, the evidence loop and the adaptive collector.

DEGRADED_GAP marks an incident whose LLM enrichment failed. It is a *safety* marker, not a
telemetry request: only an analyst can clear it. Nothing that fetches evidence may resolve it,
otherwise a degraded incident would look "sufficient" and could be routed to automatic execution.
"""

from collections.abc import Iterable

DEGRADED_GAP = "LLM enrichment unavailable (degraded mode): analyst review required"
_DEGRADED_KEY = DEGRADED_GAP.lower()


def _key(gap: str) -> str:
    return gap.strip().lower()


def is_degraded_gap(gap: str) -> bool:
    return isinstance(gap, str) and _key(gap) == _DEGRADED_KEY


def has_degraded_gap(gaps: Iterable[str] | None) -> bool:
    return any(is_degraded_gap(g) for g in gaps or [])


def fetchable_gaps(gaps: Iterable[str] | None) -> list[str]:
    """Gaps that telemetry collection can try to close (everything except the degraded marker)."""
    return [g for g in gaps or [] if isinstance(g, str) and not is_degraded_gap(g)]


def preserve_degraded_gap(
    previous_gaps: Iterable[str] | None, new_gaps: Iterable[str] | None
) -> list[str]:
    """Return `new_gaps`, re-adding DEGRADED_GAP if it was present before and has been dropped.

    Call it after every fetch round. It covers every way a fetcher can try to clear the marker:
    an authoritative `remaining_missing_evidence` list that forgets it, `resolved_gaps` naming it,
    or `resolved: True`.
    """
    result = list(new_gaps or [])
    if has_degraded_gap(previous_gaps) and not has_degraded_gap(result):
        result.append(DEGRADED_GAP)
    return result
