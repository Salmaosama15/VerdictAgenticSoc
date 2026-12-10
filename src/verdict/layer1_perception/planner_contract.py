"""Validation contract for NOna investigation plans."""

from dataclasses import dataclass

from verdict.layer1_perception.evidence_queries import build_library_query
from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.strict_query_guard import validate_scoped_query

COLLECT_KEYS = frozenset({"action", "gap_id", "query"})
STOP_KEYS = frozenset({"action", "reason"})

STOP_REASONS = frozenset({
    "no_safe_query",
    "insufficient_context",
    "budget_exhausted",
})


@dataclass(frozen=True)
class PlannerContext:
    """Trusted investigation context supplied by the collector."""

    incident_id: str
    authorized_hosts: tuple[str, ...]
    scope_start: str
    scope_end: str
    open_gap_ids: tuple[str, ...]
    remaining_queries: int
    remaining_attempts: int
    remaining_rows: int | None = None
    evidence_context: dict | None = None
    planning_step: int | None = None
    remaining_planner_steps: int | None = None

    @property
    def exhausted(self):
        """Return whether either execution budget is exhausted."""

        return (
            self.remaining_queries <= 0
            or self.remaining_attempts <= 0
            or (self.remaining_rows is not None and self.remaining_rows <= 0)
        )


def validate_stop(plan, context):
    """Validate a request to stop planning."""

    if set(plan) != STOP_KEYS:
        raise QueryGuardError("Invalid stop fields")

    reason = plan["reason"]

    if not isinstance(reason, str) or reason not in STOP_REASONS:
        raise QueryGuardError("Unsupported stop reason")

    if reason == "budget_exhausted" and not context.exhausted:
        raise QueryGuardError("Budget is not exhausted")

    return {
        "action": "stop",
        "reason": reason,
    }


def validate_collect(plan, context):
    """Validate and expand an evidence collection proposal."""

    if set(plan) != COLLECT_KEYS:
        raise QueryGuardError("Invalid collection fields")

    if context.exhausted:
        raise QueryGuardError("Investigation budget exhausted")

    gap_id = plan["gap_id"]

    if not isinstance(gap_id, str):
        raise QueryGuardError("Invalid gap identifier")

    if gap_id not in context.open_gap_ids:
        raise QueryGuardError("Gap is not open")

    query = plan["query"]

    if not isinstance(query, dict):
        raise QueryGuardError("Query must be an object")

    if "query_name" in query:
        validated = build_library_query(
            query,
            context.authorized_hosts,
            context.scope_start,
            context.scope_end,
        )
    else:
        validated = validate_scoped_query(
            query,
            context.authorized_hosts,
            context.scope_start,
            context.scope_end,
        )

    return {
        "action": "collect",
        "gap_id": gap_id,
        "query": validated,
    }


def validate_plan(plan, context):
    """Validate a proposed plan without executing it."""

    if not isinstance(plan, dict):
        raise QueryGuardError("Plan must be an object")

    action = plan.get("action")

    if action == "stop":
        return validate_stop(plan, context)

    if action == "collect":
        return validate_collect(plan, context)

    raise QueryGuardError("Unsupported planner action")
