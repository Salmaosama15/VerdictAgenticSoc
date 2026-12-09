"""SQLite integration tests for the first NOna collector stage."""

import json
import sqlite3

import pytest

from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.query_guard import QueryGuardError

START = "2026-01-01T10:00:00.000000Z"
END = "2026-01-01T10:05:00.000000Z"
GAP = "Need high severity events"


@pytest.fixture
def store(tmp_path):
    path = tmp_path / "evidence.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE raw_events (event_id TEXT PRIMARY KEY, source TEXT, "
            "host TEXT, timestamp TEXT, payload TEXT)"
        )
        payload = json.dumps({"rule": {"level": 12}})
        conn.executemany(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
            [
                ("e1", "wazuh", "host-a", START, payload),
                ("e2", "wazuh", "host-a", END, payload),
                ("e3", "wazuh", "host-b", START, payload),
                ("truth", "caldera", "host-a", START, payload),
            ],
        )
    return TargetedEvidenceStore(path, {"host-a", "host-b"}, START, END)


def make_collector(store, **kwargs):
    return EvidenceCollector(store, "inc-1", ["host-a"], START, END, **kwargs)


def collect(collector, gaps=None, iteration=1):
    return collector.collect_raw("inc-1", ["host-a"], [GAP] if gaps is None else gaps, iteration)


class FakeClient:
    external = False

    def __init__(self, response):
        self.response = response
        self.calls = 0

    def chat_json(self, system, user, retries=0):
        self.calls += 1
        return self.response


def test_fallback_retrieves_only_authorized_telemetry(store):
    collector = make_collector(store)
    result = collect(collector)
    assert [e["event_id"] for e in result["raw_events"]] == ["e1", "e2"]
    assert result["remaining_missing_evidence"] == [GAP]
    assert result["resolved_gaps"] == []
    assert result["remaining_queries"] == 19
    assert result["remaining_rows"] == 998
    assert set(collector.provenance) == {"e1", "e2"}


def test_duplicate_query_across_iterations(store):
    collector = make_collector(store)
    collect(collector)
    result = collect(collector, iteration=2)
    assert result["raw_events"] == []
    assert result["remaining_queries"] == 19
    assert result["remaining_attempts"] == 28
    assert result["audit"][-1]["status"] == "query_rejected"


def test_seed_ids_are_not_returned_again(store):
    collector = make_collector(store, initial_event_ids=["e1"])
    result = collect(collector)
    assert [e["event_id"] for e in result["raw_events"]] == ["e2"]
    assert result["remaining_rows"] == 998


def test_row_budget_preserves_count_first_protection(store):
    collector = make_collector(store, row_budget=1)
    result = collect(collector)
    assert result["raw_events"] == []
    assert result["audit"][-1]["status"] == "refinement_required"
    assert result["audit"][-1]["matched_count"] == 2
    assert result["remaining_missing_evidence"] == [GAP]


def test_query_budget_persists(store):
    collector = make_collector(store, query_budget=1)
    collect(collector)
    result = collect(collector, iteration=2)
    assert result["raw_events"] == []
    assert result["remaining_queries"] == 0
    assert result["audit"] == []


def test_no_gap_no_query(store):
    result = collect(make_collector(store), gaps=[])
    assert result["raw_events"] == []
    assert result["remaining_queries"] == 20


def test_unknown_gap_not_falsely_resolved(store):
    result = collect(make_collector(store), gaps=["Need unknown context"])
    assert result["raw_events"] == []
    assert result["remaining_missing_evidence"] == ["Need unknown context"]


def test_incident_isolation(store):
    collector = make_collector(store)
    with pytest.raises(QueryGuardError):
        collector.collect_raw("inc-2", ["host-a"], [GAP], 1)


def test_unapproved_incident_host_rejected(store):
    collector = make_collector(store)
    with pytest.raises(QueryGuardError):
        collector.collect_raw("inc-1", ["host-a", "host-b"], [GAP], 1)


def test_llm_plan_uses_same_guard_and_store(store):
    client = FakeClient({
        "action": "collect",
        "gap_id": "gap-1",
        "query": {
            "query_name": "high_severity_events",
            "host": "host-a",
            "start": START,
            "end": END,
        },
    })
    result = collect(make_collector(store, client=client))
    assert len(result["raw_events"]) == 2
    assert result["audit"][-1]["method"] == "llm"
    assert result["remaining_queries"] == 19
    assert client.calls == 1


def test_invalid_llm_plan_falls_back(store):
    client = FakeClient({"action": "execute"})
    result = collect(make_collector(store, client=client))
    assert len(result["raw_events"]) == 2
    assert result["audit"][-1]["method"] == "fallback"


def test_llm_cannot_select_host_outside_active_incident(store):
    client = FakeClient({
        "action": "collect",
        "gap_id": "gap-1",
        "query": {
            "query_name": "high_severity_events",
            "host": "host-b",
            "start": START,
            "end": END,
        },
    })
    result = collect(make_collector(store, client=client))
    assert {event["host"] for event in result["raw_events"]} == {"host-a"}
    assert result["audit"][-1]["method"] == "fallback"


def test_planner_budget_persists(store):
    client = FakeClient({"action": "stop", "reason": "insufficient_context"})
    collector = make_collector(store, client=client, planner_budget=1)
    first = collect(collector)
    assert first["raw_events"] == []
    second = collect(collector, iteration=2)
    assert len(second["raw_events"]) == 2
    assert client.calls == 1


def test_external_client_not_called(store):
    client = FakeClient(None)
    client.external = True
    result = collect(make_collector(store, client=client))
    assert client.calls == 0
    assert len(result["raw_events"]) == 2
