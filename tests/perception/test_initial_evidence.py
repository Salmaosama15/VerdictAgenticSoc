"""Trusted initial incident evidence is usable without being returned twice."""

import json
import sqlite3

import pytest

from verdict.layer1_perception.cross_host import HostInventory
from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.query_guard import QueryGuardError

START = "2026-01-01T10:00:00.000000Z"
END = "2026-01-01T10:05:00.000000Z"
ANCHOR = "2026-01-01T10:02:00.000000Z"
HOSTS = {"host-a", "host-b"}


def seed(**changes):
    event = {
        "event_id": "seed",
        "source": "wazuh",
        "host": "host-a",
        "timestamp": ANCHOR,
        "payload": json.dumps({
            "rule": {"level": 12},
            "data": {"src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "event_type": "flow"},
        }),
    }
    event.update(changes)
    return event


@pytest.fixture
def setup(tmp_path):
    path = tmp_path / "evidence.db"
    related = seed(event_id="related", host="host-b")
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE raw_events (event_id TEXT PRIMARY KEY, source TEXT, "
            "host TEXT, timestamp TEXT, payload TEXT)"
        )
        conn.executemany(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
            [tuple(event[k] for k in ("event_id", "source", "host", "timestamp", "payload"))
             for event in (seed(), related)],
        )
    store = TargetedEvidenceStore(path, HOSTS, START, END)
    inventory = HostInventory(HOSTS)
    inventory.register("host-a", "192.0.2.1")
    inventory.register("host-b", "192.0.2.2")
    return store, inventory


def make(setup, events):
    store, inventory = setup
    return EvidenceCollector(
        store, "inc", ["host-a"], START, END, inventory=inventory, initial_events=events
    )


def test_initial_evidence_supports_collection_without_fallback_query(setup):
    collector = make(setup, [seed()])
    result = collector.collect_raw("inc", ["host-a"], ["Need additional context"], 1)
    assert result["initial_evidence_ids"] == ["seed"]
    assert [e["event_id"] for e in result["raw_events"]] == ["related"]
    assert result["pivoted_hosts"] == ["host-b"]
    assert result["resolved_gaps"] == []
    assert result["remaining_rows"] == 999
    assert result["audit"][0]["anchor_event_id"] == "seed"
    assert result["audit"][0]["method"] == "pivot"


def test_initial_evidence_is_not_returned_again(setup):
    collector = make(setup, [seed(), seed()])
    result = collector.collect_raw("inc", ["host-a"], ["Need high severity events"], 1)
    assert result["initial_evidence_ids"] == ["seed"]
    assert [e["event_id"] for e in result["raw_events"]] == ["related"]
    assert result["remaining_rows"] == 999
    assert result["audit"][0]["status"] == "no_new_evidence"
    assert result["audit"][0]["known_matched_count"] == 1


@pytest.mark.parametrize("changes", [
    {"source": "caldera"},
    {"host": "host-b"},
    {"timestamp": "2026-01-01T11:00:00Z"},
    {"payload": "not json"},
    {"event_id": ""},
])
def test_invalid_initial_evidence_rejected(setup, changes):
    with pytest.raises(QueryGuardError):
        make(setup, [seed(**changes)])


def test_conflicting_initial_id_rejected(setup):
    with pytest.raises(QueryGuardError):
        make(setup, [seed(), seed(timestamp=START)])


def test_no_gap_no_query_with_seed(setup):
    collector = make(setup, [seed()])
    result = collector.collect_raw("inc", ["host-a"], [], 1)
    assert result["raw_events"] == []
    assert result["audit"] == []
    assert result["remaining_queries"] == 20


def test_seed_input_limit(setup):
    with pytest.raises(QueryGuardError):
        make(setup, [seed(event_id=f"e{i}") for i in range(201)])
