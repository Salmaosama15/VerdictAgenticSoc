"""Novelty-aware read-only retrieval and bounded incident planning context."""

import json
import sqlite3
from datetime import datetime, timedelta

import pytest

from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.investigation_context import summarize_context
from verdict.layer1_perception.query_guard import QueryGuardError

START = "2026-01-01T10:00:00.000000Z"
END = "2026-01-01T10:01:00.000000Z"
HOSTS = {"host-a", "host-b"}
GAP = "Need network communication evidence"
FIELDS = ("event_id", "source", "host", "timestamp", "payload")


def event(event_id, second=10, **changes):
    result = {
        "event_id": event_id,
        "source": "wazuh",
        "host": "host-a",
        "timestamp": (datetime.fromisoformat(START) + timedelta(seconds=second)).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        ),
        "payload": json.dumps({"data": {"dest_ip": "192.0.2.2"}, "rule": {"level": 12}}),
    }
    return {**result, **changes}


def make_store(tmp_path, events):
    path = tmp_path / "events.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE raw_events(event_id TEXT PRIMARY KEY, source TEXT, "
            "host TEXT, timestamp TEXT, payload TEXT)"
        )
        conn.executemany(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
            [tuple(item[key] for key in FIELDS) for item in events],
        )
    return TargetedEvidenceStore(path, HOSTS, START, END)


def query(**changes):
    return {"tool": "get_network", "host": "host-a", "start": START, "end": END, **changes}


def collector(store, **kwargs):
    return EvidenceCollector(store, "inc", ["host-a"], START, END, **kwargs)


def run(instance, gaps=None, iteration=1):
    return instance.collect_raw("inc", ["host-a"], [GAP] if gaps is None else gaps, iteration)


def test_store_does_not_return_known_payloads(tmp_path):
    store = make_store(tmp_path, [event("known")])
    result = store.retrieve(query(), known_event_ids={"known"})
    assert result["status"] == "no_new_evidence"
    assert result["total_matched_count"] == result["known_matched_count"] == 1
    assert result["matched_count"] == result["returned_count"] == 0
    assert result["events"] == []


def test_known_records_do_not_consume_row_budget(tmp_path):
    seeds = [event(f"known-{i}") for i in range(107)]
    result = run(collector(make_store(tmp_path, seeds), initial_events=seeds))
    assert result["remaining_rows"] == 1000
    assert result["remaining_queries"] == 19
    assert result["raw_events"] == []
    assert result["audit"][0]["known_matched_count"] == 107
    assert result["remaining_missing_evidence"] == [GAP]
    assert result["resolved_gaps"] == []


def test_novel_count_controls_limit_not_total(tmp_path):
    known = [event(f"known-{i}") for i in range(200)]
    novel = [event(f"new-{i}") for i in range(20)]
    store = make_store(tmp_path, known + novel)
    result = run(collector(store, initial_events=known, row_budget=20))
    assert len(result["raw_events"]) == 20
    assert result["remaining_rows"] == 0
    assert result["refinement_reports"] == []
    assert result["audit"][0]["total_matched_count"] == 220
    assert result["audit"][0]["matched_count"] == 20


def test_refinement_counts_only_novel_rows(tmp_path):
    known = [event(f"known-{i}") for i in range(100)]
    novel = [event(f"new-{i}", i * 60 / 211) for i in range(212)]
    result = run(collector(make_store(tmp_path, known + novel), initial_events=known))
    assert len(result["raw_events"]) == 212
    report = result["refinement_reports"][0]
    assert report["complete"] and report["retrieved_count"] == 212
    assert report["original_matched_count"] == 212
    assert report["original_total_matched_count"] == 312
    assert report["original_known_matched_count"] == 100
    assert result["remaining_rows"] == 788


def test_no_matches_distinct_from_known_only(tmp_path):
    store = make_store(tmp_path, [event("known")])
    result = store.retrieve(query(host="host-b"), known_event_ids={"known"})
    assert result["status"] == "no_evidence"
    assert result["total_matched_count"] == result["known_matched_count"] == 0


def test_scope_and_filter_still_apply_before_novelty(tmp_path):
    store = make_store(tmp_path, [event("known"), event("outside", host="host-b"),
        event("truth", source="caldera"), event("late", 90)])
    result = store.retrieve(query(), known_event_ids={"known"})
    assert result["total_matched_count"] == 1
    with pytest.raises(QueryGuardError):
        store.retrieve(query(host="unauthorized"), known_event_ids={"known"})


def test_exclusion_not_a_planner_query_parameter(tmp_path):
    store = make_store(tmp_path, [event("known")])
    with pytest.raises(QueryGuardError):
        store.retrieve(query(known_event_ids=["known"]))


def test_ids_without_payload_are_still_loaded_for_context(tmp_path):
    store = make_store(tmp_path, [event("known")])
    instance = collector(store, initial_event_ids=["known"])
    result = run(instance)
    assert result["raw_events"] == []
    assert "known" in instance.retrieved_evidence
    assert result["remaining_rows"] == 999


def test_overlapping_query_reuses_retrieved_payloads(tmp_path):
    store = make_store(tmp_path, [event("e1")])
    instance = collector(store)
    result = run(instance, [GAP, "Need high severity events"])
    assert len(result["raw_events"]) == 1
    assert result["remaining_rows"] == 999
    assert result["audit"][-1]["status"] == "no_new_evidence"


class Client:
    external = False

    def __init__(self):
        self.payloads = []

    def chat_json(self, system, user, retries=0):
        self.payloads.append(json.loads(user))
        return {"action": "collect", "gap_id": self.payloads[-1]["gap_id"], "query": query()}


def test_planner_receives_initial_and_previous_context(tmp_path):
    seed = event("private-seed-id")
    client = Client()
    instance = collector(
        make_store(tmp_path, [seed]), client=client, initial_events=[seed], max_plan_steps=1
    )
    run(instance)
    run(instance, iteration=2)
    first, second = client.payloads
    assert first["remaining_rows"] == 1000
    assert first["evidence_context"]["by_host"]["host-a"]["network_activity"] == 1
    assert first["evidence_context"]["recent_queries"] == []
    assert second["evidence_context"]["recent_queries"][0]["status"] == "no_new_evidence"
    assert second["evidence_context"]["recent_queries"][0]["query_name"] == "network_activity"
    encoded = json.dumps(second["evidence_context"])
    assert "private-seed-id" not in encoded and "192.0.2.2" not in encoded
    assert "payload" not in encoded and "returned_event_ids" not in encoded


def test_context_history_is_bounded():
    entries = [{"method": "fallback", "status": "success", "returned_count": i,
                "returned_event_ids": ["secret"]} for i in range(30)]
    context = summarize_context({}, {}, entries, {f"host-{i}" for i in range(20)})
    assert len(context["recent_queries"]) == 12
    assert context["older_queries_omitted"] == 18
    assert context["recent_queries"][-1]["returned_count"] == 29
    assert len(context["by_host"]) == 16 and context["hosts_omitted"] == 4
    assert "secret" not in json.dumps(context)


def test_external_planner_remains_disabled(tmp_path):
    client = Client()
    client.external = True
    result = run(collector(make_store(tmp_path, [event("e1")]), client=client))
    assert client.payloads == []
    assert len(result["raw_events"]) == 1
