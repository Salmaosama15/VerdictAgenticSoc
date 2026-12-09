"""Bounded no-progress replanning with a mock local client and SQLite telemetry."""

import json
import sqlite3

import pytest

from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore

START = "2026-01-01T10:00:00.000000Z"
END = "2026-01-01T10:01:00.000000Z"
GAP = "Need network communication evidence"


class Client:
    external = False

    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def chat_json(self, system, user, retries=0):
        self.calls.append(json.loads(user))
        return next(self.responses)


def plan(tool="get_network", **changes):
    return {
        "action": "collect", "gap_id": "gap-1",
        "query": {"tool": tool, "host": "host-a", "start": START, "end": END, **changes},
    }


def stop():
    return {"action": "stop", "reason": "insufficient_context"}


@pytest.fixture
def setup(tmp_path):
    path = tmp_path / "events.db"
    seed = {
        "event_id": "seed", "source": "wazuh", "host": "host-a", "timestamp": START,
        "payload": json.dumps({"data": {"dest_ip": "192.0.2.2"}}),
    }
    other = {**seed, "event_id": "alert", "payload": json.dumps({"rule": {"level": 12}})}
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE raw_events(event_id TEXT PRIMARY KEY, source TEXT, "
            "host TEXT, timestamp TEXT, payload TEXT)"
        )
        conn.executemany(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
            [tuple(event[k] for k in ("event_id", "source", "host", "timestamp", "payload"))
             for event in (seed, other)],
        )
    return TargetedEvidenceStore(path, {"host-a", "host-b"}, START, END), seed


def make(setup, client, **kwargs):
    store, seed = setup
    return EvidenceCollector(
        store, "inc", ["host-a"], START, END, initial_events=[seed], client=client, **kwargs
    )


def run(instance, iteration=1):
    return instance.collect_raw("inc", ["host-a"], [GAP], iteration)


def test_known_only_query_replans_to_new_evidence(setup):
    client = Client([plan(), plan("get_high_severity")])
    result = run(make(setup, client))
    assert [e["event_id"] for e in result["raw_events"]] == ["alert"]
    assert len(client.calls) == 2
    assert client.calls[1]["planning_step"] == 2
    assert client.calls[1]["evidence_context"]["recent_queries"][-1]["status"] == "no_new_evidence"
    assert result["remaining_queries"] == 18 and result["remaining_rows"] == 999
    assert result["resolved_gaps"] == []


def test_empty_query_replans(setup):
    client = Client([plan("get_file_writes"), plan("get_high_severity")])
    result = run(make(setup, client))
    assert client.calls[1]["evidence_context"]["recent_queries"][-1]["status"] == "no_evidence"
    assert len(result["raw_events"]) == 1


def test_progress_returns_for_reassessment(setup):
    client = Client([plan("get_high_severity"), plan()])
    result = run(make(setup, client))
    assert len(client.calls) == 1
    assert result["remaining_missing_evidence"] == [GAP]
    assert len(result["raw_events"]) == 1


def test_stop_after_no_progress_preserves_gap(setup):
    client = Client([plan(), stop()])
    result = run(make(setup, client))
    assert len(client.calls) == 2
    assert result["audit"][-1]["status"] == "insufficient_context"
    assert result["remaining_missing_evidence"] == [GAP]
    assert result["remaining_rows"] == 1000


def test_repeat_is_rejected_and_fallback_not_reissued(setup):
    client = Client([plan(), plan(limit=10), plan(limit=20)])
    result = run(make(setup, client))
    assert len(client.calls) == 3
    assert result["remaining_queries"] == 19
    assert result["remaining_attempts"] == 27
    assert result["remaining_plans"] == 2
    assert result["audit"][-1]["status"] == "fallback_already_attempted"
    assert result["raw_events"] == []


def test_global_planner_budget_persists(setup):
    client = Client([plan(), plan("get_high_severity")])
    instance = make(setup, client, planner_budget=1)
    first = run(instance)
    second = run(instance, iteration=2)
    assert len(client.calls) == 1
    assert first["remaining_plans"] == second["remaining_plans"] == 0


def test_query_budget_stops_replanning(setup):
    client = Client([plan(), plan("get_high_severity")])
    result = run(make(setup, client, query_budget=1))
    assert len(client.calls) == 1 and result["remaining_queries"] == 0


def test_invalid_followup_cannot_expand_scope(setup):
    client = Client([plan(), plan("get_high_severity", host="host-b")])
    result = run(make(setup, client))
    assert len(client.calls) == 2
    assert result["active_hosts"] == ["host-a"]
    assert result["remaining_queries"] == 19
    assert any(e["status"] == "no_valid_plan" for e in result["audit"])
    assert result["raw_events"] == []


def test_external_client_never_called(setup):
    client = Client([plan()])
    client.external = True
    result = run(make(setup, client))
    assert client.calls == [] and result["remaining_plans"] == 5


def test_invalid_step_cap_rejected(setup):
    with pytest.raises(ValueError, match="planning step"):
        make(setup, Client([]), max_plan_steps=0)
