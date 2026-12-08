"""Regression tests for bounded automatic refinement of defensive telemetry queries."""

import json
import sqlite3
from datetime import datetime, timedelta

from verdict.layer1_perception.cross_host import HostInventory
from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore

START = "2026-01-01T10:00:00.000000Z"
END = "2026-01-01T10:01:00.000000Z"
HOSTS = {"host-a", "host-b"}


def timestamp(seconds):
    return (datetime.fromisoformat(START) + timedelta(seconds=seconds)).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )


def row(event_id, seconds, host="host-a", source="wazuh", level=12):
    payload = {"rule": {"level": level}, "data": {
        "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "app_proto": "tls",
    }}
    return event_id, source, host, timestamp(seconds), json.dumps(payload)


def setup(tmp_path, rows, **kwargs):
    path = tmp_path / "test.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE raw_events(event_id TEXT PRIMARY KEY, source TEXT, "
            "host TEXT, timestamp TEXT, payload TEXT)"
        )
        conn.executemany("INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)", rows)
    return EvidenceCollector(
        TargetedEvidenceStore(path, HOSTS, START, END),
        "inc", ["host-a"], START, END, **kwargs,
    )


def run(collector, iteration=1, gap="Need high severity events"):
    return collector.collect_raw("inc", sorted(collector.active_hosts), [gap], iteration)


def distributed_rows(n=212):
    return [row(f"e{i}", i * 60 / (n - 1)) for i in range(n)]


def test_up_to_hard_limit_needs_only_one_query(tmp_path):
    result = run(setup(tmp_path, distributed_rows(173)))
    assert len(result["raw_events"]) == 173
    assert result["remaining_queries"] == 19
    assert result["refinement_reports"] == []


def test_oversized_query_recovers_whole_scope(tmp_path):
    rows = distributed_rows() + [row("mid", 30), row("after-mid", 30.000001)]
    collector = setup(tmp_path, rows)
    result = run(collector)
    assert {e["event_id"] for e in result["raw_events"]} == {r[0] for r in rows}
    assert len(result["raw_events"]) == len(rows)
    report = result["refinement_reports"][0]
    assert report["complete"] and report["retrieved_count"] == len(rows)
    assert report["uncovered_windows"] == []
    assert result["remaining_queries"] == 17
    assert result["remaining_attempts"] == 27
    assert result["remaining_refinements"] == 6
    assert result["remaining_rows"] == 1000 - len(rows)
    assert all(len(collector.provenance[r[0]]) == 1 for r in rows)
    assert result["resolved_gaps"] == []


def test_refinement_preserves_source_host_and_tool_filter(tmp_path):
    rows = distributed_rows() + [row("other", 10, host="host-b"),
        row("eval", 10, source="caldera"), row("low", 10, level=1)]
    result = run(setup(tmp_path, rows))
    assert len(result["raw_events"]) == 212
    assert all(e["host"] == "host-a" and e["source"] == "wazuh" for e in result["raw_events"])
    assert all(e["event_id"] not in {"low", "other", "eval"} for e in result["raw_events"])


def test_incomplete_coverage_when_child_budget_exhausted(tmp_path):
    collector = setup(tmp_path, distributed_rows(), refinement_budget=1)
    result = run(collector)
    report = result["refinement_reports"][0]
    assert not report["complete"] and len(report["uncovered_windows"]) == 1
    assert 0 < len(result["raw_events"]) < 212
    assert result["remaining_refinements"] == 0
    assert run(collector, iteration=2)["remaining_refinements"] == 0


def test_global_query_budget_also_applies(tmp_path):
    result = run(setup(tmp_path, distributed_rows(), query_budget=1))
    assert not result["refinement_reports"][0]["complete"]
    assert result["raw_events"] == []
    assert result["remaining_queries"] == 0


def test_global_attempt_budget_also_applies(tmp_path):
    result = run(setup(tmp_path, distributed_rows(), attempt_budget=1))
    assert not result["refinement_reports"][0]["complete"]
    assert result["raw_events"] == []
    assert result["remaining_attempts"] == 0


def test_global_row_budget_not_bypassed(tmp_path):
    result = run(setup(tmp_path, distributed_rows(), row_budget=100))
    report = result["refinement_reports"][0]
    assert not report["complete"]
    assert report["uncovered_windows"][0]["reason"] == "insufficient_row_budget"
    assert result["raw_events"] == [] and result["remaining_rows"] == 100


def test_dense_timestamp_stops_with_explicit_uncovered_window(tmp_path):
    result = run(setup(tmp_path, [row(f"e{i}", 30) for i in range(212)]))
    report = result["refinement_reports"][0]
    assert not report["complete"]
    assert result["raw_events"] == []
    assert len(report["child_audit_indices"]) <= 8
    assert result["remaining_missing_evidence"] == ["Need high severity events"]


def test_pivot_refinement_consumes_same_pivot_budget(tmp_path):
    inventory = HostInventory(HOSTS)
    inventory.register("host-a", "192.0.2.1")
    inventory.register("host-b", "192.0.2.2")
    rows = [row("seed", 30)] + [row(f"p{i}", i * 60 / 211, "host-b") for i in range(212)]
    result = run(setup(tmp_path, rows, inventory=inventory, pivot_budget=3))
    assert result["pivoted_hosts"] == ["host-b"]
    assert result["remaining_pivots"] == 0
    assert len(result["raw_events"]) == 213
    assert result["refinement_reports"][0]["complete"]
    pivots = [a for a in result["audit"] if a["method"] == "pivot"]
    assert len(pivots) == 3
    assert all(a["anchor_event_id"] == "seed" for a in pivots)
