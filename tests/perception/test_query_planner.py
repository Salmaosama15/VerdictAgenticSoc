"""Tests for the optional NOna LLM planner."""

import json
from dataclasses import replace

import pytest

from verdict.layer1_perception.planner_contract import PlannerContext
from verdict.layer1_perception.query_planner import propose_plan

CONTEXT = PlannerContext(
    incident_id="INC-TEST",
    authorized_hosts=("host-a", "host-b"),
    scope_start="2026-01-01T10:00:00Z",
    scope_end="2026-01-01T12:00:00Z",
    open_gap_ids=("gap-1", "gap-2"),
    remaining_queries=5,
    remaining_attempts=10,
)


class FakeClient:
    """Simulated LLM client requiring no API or network."""

    external = False

    def __init__(self, response=None, error=False):
        self.response = response
        self.error = error
        self.calls = []

    def chat_json(self, system, user, retries=2):
        self.calls.append({
            "system": system,
            "user": user,
            "retries": retries,
        })

        if self.error:
            raise RuntimeError("Simulated client failure")

        return self.response


def named_plan(**changes):
    plan = {
        "action": "collect",
        "gap_id": "gap-1",
        "query": {
            "query_name": "authentication_events",
            "host": "host-a",
            "start": "2026-01-01T10:00:00Z",
            "end": "2026-01-01T10:05:00Z",
        },
    }

    plan.update(changes)

    return plan


def run(client, context=CONTEXT, **kwargs):
    return propose_plan(
        client,
        context,
        "gap-1",
        "Need authentication evidence",
        **kwargs,
    )


def test_valid_library_proposal():
    client = FakeClient(named_plan())

    result = run(client)

    assert result["action"] == "collect"
    assert result["gap_id"] == "gap-1"
    assert result["query"]["tool"] == "get_events"


def test_valid_raw_proposal():
    client = FakeClient(named_plan(query={
        "tool": "get_high_severity",
        "host": "host-a",
        "start": "2026-01-01T10:00:00Z",
        "end": "2026-01-01T10:05:00Z",
        "limit": 50,
    }))

    result = run(client)

    assert result["query"]["tool"] == "get_high_severity"


def test_valid_stop_proposal():
    client = FakeClient({
        "action": "stop",
        "reason": "insufficient_context",
    })

    assert run(client) == {
        "action": "stop",
        "reason": "insufficient_context",
    }


@pytest.mark.parametrize(
    "response",
    [
        None,
        [],
        {"action": "unknown"},
        {"action": "stop", "reason": "budget_exhausted"},
        {"action": "collect", "resolved": True},
    ],
)
def test_invalid_response_requests_fallback(response):
    assert run(FakeClient(response)) is None


def test_client_failure_requests_fallback():
    assert run(FakeClient(error=True)) is None


def test_unconfigured_client():
    assert run(None) is None


@pytest.mark.parametrize(
    "field",
    ["remaining_queries", "remaining_attempts"],
)
def test_exhausted_budget_skips_llm(field):
    context = replace(CONTEXT, **{field: 0})
    client = FakeClient(named_plan())

    result = run(client, context)

    assert result["reason"] == "budget_exhausted"
    assert client.calls == []


def test_other_gap_rejected():
    client = FakeClient(named_plan(gap_id="gap-2"))

    assert run(client) is None


def test_unauthorized_host_rejected():
    plan = named_plan()
    plan["query"]["host"] = "unauthorized-host"

    assert run(FakeClient(plan)) is None


def test_external_client_blocked_by_default():
    client = FakeClient(named_plan())
    client.external = True

    assert run(client) is None
    assert client.calls == []


def test_explicit_external_permission_with_mock():
    client = FakeClient(named_plan())
    client.external = True

    result = run(client, allow_external=True)

    assert result["action"] == "collect"
    assert len(client.calls) == 1


def test_prompt_contains_bounded_context():
    client = FakeClient(named_plan())

    run(client)

    assert len(client.calls) == 1

    call = client.calls[0]
    payload = json.loads(call["user"])

    assert payload["gap_id"] == "gap-1"
    assert payload["authorized_hosts"] == ["host-a", "host-b"]
    assert payload["remaining_queries"] == 5
    assert payload["approved_query_library"]
    assert payload["approved_filter_fields"]
    assert call["retries"] == 0
    assert "incident_id" not in payload
    assert "raw_events" not in payload


def test_oversized_gap_description_rejected():
    client = FakeClient(named_plan())

    result = propose_plan(
        client,
        CONTEXT,
        "gap-1",
        "x" * 2000,
    )

    assert result is None
    assert client.calls == []


def test_unknown_requested_gap():
    client = FakeClient(named_plan())

    result = propose_plan(
        client,
        CONTEXT,
        "gap-999",
        "Need evidence",
    )

    assert result is None
    assert client.calls == []
