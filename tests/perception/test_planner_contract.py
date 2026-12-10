"""Tests for the NOna planner validation contract."""

from dataclasses import replace

import pytest

from verdict.layer1_perception.planner_contract import (
    PlannerContext,
    validate_plan,
)
from verdict.layer1_perception.query_guard import QueryGuardError

CONTEXT = PlannerContext(
    incident_id="INC-TEST",
    authorized_hosts=("host-a", "host-b"),
    scope_start="2026-01-01T10:00:00Z",
    scope_end="2026-01-01T12:00:00Z",
    open_gap_ids=("gap-1", "gap-2"),
    remaining_queries=5,
    remaining_attempts=10,
)


def named_query(**changes):
    query = {
        "query_name": "authentication_events",
        "host": "host-a",
        "start": "2026-01-01T10:00:00Z",
        "end": "2026-01-01T10:05:00Z",
    }
    query.update(changes)
    return query


def make_plan(**changes):
    plan = {
        "action": "collect",
        "gap_id": "gap-1",
        "query": named_query(),
    }
    plan.update(changes)
    return plan


def raw_query(**changes):
    query = {
        "tool": "get_high_severity",
        "host": "host-a",
        "start": "2026-01-01T10:00:00Z",
        "end": "2026-01-01T10:05:00Z",
        "limit": 100,
    }
    query.update(changes)
    return query


def test_valid_library_plan():
    result = validate_plan(make_plan(), CONTEXT)

    assert result["action"] == "collect"
    assert result["gap_id"] == "gap-1"
    assert result["query"]["tool"] == "get_events"
    assert result["query"]["host"] == "host-a"


def test_valid_raw_plan():
    result = validate_plan(
        make_plan(query=raw_query()),
        CONTEXT,
    )

    assert result["query"]["tool"] == "get_high_severity"


@pytest.mark.parametrize(
    "changes",
    [
        {"action": "execute"},
        {"gap_id": "gap-999"},
        {"gap_id": []},
        {"query": None},
        {"resolved": True},
        {"query": named_query(host="unknown-host")},
        {"query": named_query(query_name="unknown")},
        {"query": named_query(filters={})},
    ],
)
def test_invalid_collection_plans(changes):
    with pytest.raises(QueryGuardError):
        validate_plan(make_plan(**changes), CONTEXT)


@pytest.mark.parametrize(
    "reason",
    ["no_safe_query", "insufficient_context"],
)
def test_valid_stop(reason):
    plan = {
        "action": "stop",
        "reason": reason,
    }

    assert validate_plan(plan, CONTEXT) == plan


def test_false_budget_exhaustion():
    with pytest.raises(QueryGuardError):
        validate_plan(
            {
                "action": "stop",
                "reason": "budget_exhausted",
            },
            CONTEXT,
        )


@pytest.mark.parametrize(
    "field",
    ["remaining_queries", "remaining_attempts"],
)
def test_exhausted_collection_budget(field):
    context = replace(CONTEXT, **{field: 0})

    with pytest.raises(QueryGuardError):
        validate_plan(make_plan(), context)


@pytest.mark.parametrize(
    "field",
    ["remaining_queries", "remaining_attempts"],
)
def test_valid_budget_stop(field):
    context = replace(CONTEXT, **{field: 0})

    result = validate_plan(
        {
            "action": "stop",
            "reason": "budget_exhausted",
        },
        context,
    )

    assert result["reason"] == "budget_exhausted"


def test_stop_cannot_resolve_gaps():
    with pytest.raises(QueryGuardError):
        validate_plan(
            {
                "action": "stop",
                "reason": "no_safe_query",
                "resolved": True,
            },
            CONTEXT,
        )


def test_unsupported_raw_tool():
    with pytest.raises(QueryGuardError):
        validate_plan(
            make_plan(query=raw_query(tool="unknown")),
            CONTEXT,
        )


def test_raw_query_outside_scope():
    with pytest.raises(QueryGuardError):
        validate_plan(
            make_plan(
                query=raw_query(
                    start="2026-01-01T09:00:00Z"
                )
            ),
            CONTEXT,
        )
