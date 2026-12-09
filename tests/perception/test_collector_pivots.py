"""Stage 2: bounded cross-host investigation using synthetic Wazuh rows."""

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
NEAR = "2026-01-01T10:02:10.000000Z"
HOSTS = {"host-a", "host-b", "host-c"}
A, B, C = "192.0.2.1", "192.0.2.2", "192.0.2.3"
GAP = "Need high severity events"


def row(event_id, host, src, dst, *, ts=ANCHOR, level=3, app="tls", source="wazuh"):
    payload = {
        "rule": {"level": level},
        "data": {"src_ip": src, "dest_ip": dst, "event_type": "flow", "app_proto": app},
    }
    return event_id, source, host, ts, json.dumps(payload)


def anchor(**kwargs):
    return row("seed", "host-a", A, B, **{"level": 12, **kwargs})


def related(**kwargs):
    return row("related", "host-b", A, B, **{"ts": NEAR, **kwargs})


def setup(tmp_path, rows, *, inventory=True, **kwargs):
    path = tmp_path / "evidence.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE raw_events (event_id TEXT PRIMARY KEY, source TEXT, "
            "host TEXT, timestamp TEXT, payload TEXT)"
        )
        conn.executemany("INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)", rows)
    store = TargetedEvidenceStore(path, HOSTS, START, END)
    if inventory is True:
        inventory = HostInventory(HOSTS)
        for host, address in (("host-a", A), ("host-b", B), ("host-c", C)):
            inventory.register(host, address)
    return EvidenceCollector(
        store, "inc-1", ["host-a"], START, END, inventory=inventory, **kwargs
    )


def collect(collector, *, iteration=1, gaps=None):
    return collector.collect_raw(
        "inc-1", sorted(collector.active_hosts), [GAP] if gaps is None else gaps, iteration
    )


def pivot_audit(result):
    return [entry for entry in result["audit"] if entry["method"] == "pivot"]


def test_pivot_returns_only_related_authorized_telemetry(tmp_path):
    rows = [
        anchor(), related(),
        row("unrelated", "host-b", C, B, ts=NEAR),
        row("late", "host-b", A, B, ts=END),
        row("truth", "host-b", A, B, ts=NEAR, source="caldera"),
    ]
    collector = setup(tmp_path, rows)
    result = collect(collector)
    assert {e["event_id"] for e in result["raw_events"]} == {"seed", "related"}
    assert result["pivoted_hosts"] == ["host-b"]
    assert result["active_hosts"] == ["host-a", "host-b"]
    assert result["resolved_gaps"] == []
    assert result["remaining_missing_evidence"] == [GAP]
    candidate = result["pivot_candidates"][0]
    assert candidate["status"] == "unverified"
    assert candidate["pivot_status"] == "related_telemetry_found"
    entry = pivot_audit(result)[0]
    assert entry["anchor_event_id"] == "seed"
    assert entry["returned_event_ids"] == ["related"]
    assert entry["audit_index"] in collector.provenance["related"]
    assert entry["start"] == "2026-01-01T10:01:00.000000Z"
    assert entry["end"] == "2026-01-01T10:03:00.000000Z"
    assert result["remaining_queries"] == 18
    assert result["remaining_rows"] == 998


def test_pivot_checks_destination_field_if_source_has_no_match(tmp_path):
    collector = setup(tmp_path, [anchor(), row("reply", "host-b", B, A, ts=NEAR)])
    result = collect(collector)
    assert result["pivoted_hosts"] == ["host-b"]
    assert [x["peer_field"] for x in pivot_audit(result)] == ["net_src", "net_dst"]
    assert result["remaining_pivots"] == 4


def test_unconfirmed_candidate_not_added_to_active_hosts(tmp_path):
    collector = setup(tmp_path, [anchor(), row("other", "host-b", C, B, ts=NEAR)])
    result = collect(collector)
    assert result["pivoted_hosts"] == []
    assert result["active_hosts"] == ["host-a"]
    assert collector.guard.authorized_hosts == {"host-a"}
    assert result["pivot_candidates"][0]["pivot_status"] == "no_related_telemetry_returned"
    with pytest.raises(QueryGuardError):
        collector.collect_raw("inc-1", ["host-a", "host-b"], [GAP], 2)


def test_inventory_absent_disables_pivoting(tmp_path):
    result = collect(setup(tmp_path, [anchor(), related()], inventory=None))
    assert result["pivot_candidates"] == []
    assert pivot_audit(result) == []
    assert {e["host"] for e in result["raw_events"]} == {"host-a"}


def test_ambiguous_destination_address_not_pivoted(tmp_path):
    inventory = HostInventory(HOSTS)
    for host, address in (("host-a", A), ("host-b", B), ("host-c", B)):
        inventory.register(host, address)
    result = collect(setup(tmp_path, [anchor(), related()], inventory=inventory))
    assert result["pivot_candidates"] == []
    assert pivot_audit(result) == []


def test_inventory_cannot_expand_authorized_scope(tmp_path):
    inventory = HostInventory(HOSTS | {"unapproved"})
    with pytest.raises(QueryGuardError, match="Inventory"):
        setup(tmp_path, [anchor()], inventory=inventory)


def test_dns_only_candidate_preserved_without_automatic_query(tmp_path):
    result = collect(
        setup(tmp_path, [anchor(level=3, app="dns"), related(app="dns")]),
        gaps=["Need network activity"],
    )
    candidate = result["pivot_candidates"][0]
    assert candidate["priority_tier"] == 4
    assert candidate["evidence_ids"] == ["seed"]
    assert candidate["pivot_status"] == "infrastructure_deferred"
    assert pivot_audit(result) == []
    assert result["pivoted_hosts"] == []


def test_dns_with_security_signal_can_pivot(tmp_path):
    result = collect(setup(tmp_path, [anchor(app="dns"), related(app="dns")]))
    assert result["pivot_candidates"][0]["priority_tier"] == 1
    assert result["pivoted_hosts"] == ["host-b"]


@pytest.mark.parametrize("budget", [{"row_budget": 1}, {"query_budget": 1}, {"attempt_budget": 1}])
def test_pivots_share_existing_budgets(tmp_path, budget):
    result = collect(setup(tmp_path, [anchor(), related()], **budget))
    assert result["pivoted_hosts"] == []
    assert result["pivot_candidates"][0]["pivot_status"] == "budget_exhausted"
    assert pivot_audit(result) == []


def test_pivot_attempt_budget_persists(tmp_path):
    collector = setup(
        tmp_path, [anchor(), row("reply", "host-b", B, A, ts=NEAR)], pivot_budget=1
    )
    first = collect(collector)
    second = collect(collector, iteration=2)
    assert len(pivot_audit(first)) == 1
    assert first["remaining_pivots"] == second["remaining_pivots"] == 0
    assert pivot_audit(second) == []
    assert second["pivoted_hosts"] == []


def test_no_recursive_pivot_within_one_collection_call(tmp_path):
    rows = [anchor(), row("b-ref", "host-b", A, C, ts=NEAR), row("c-ref", "host-c", B, C)]
    collector = setup(tmp_path, rows)
    first = collect(collector)
    assert first["pivoted_hosts"] == ["host-b"]
    assert "host-c" not in first["active_hosts"]
    second = collect(collector, iteration=2)
    assert second["pivoted_hosts"] == ["host-c"]
    assert second["active_hosts"] == sorted(HOSTS)
    assert {e["event_id"] for e in second["raw_events"]} == {"c-ref"}


def test_max_pivot_hosts_is_cumulative(tmp_path):
    rows = [anchor(), row("b-ref", "host-b", A, C, ts=NEAR), row("c-ref", "host-c", B, C)]
    collector = setup(tmp_path, rows, max_pivot_hosts=1)
    assert collect(collector)["pivoted_hosts"] == ["host-b"]
    second = collect(collector, iteration=2)
    assert second["pivoted_hosts"] == []
    assert second["active_hosts"] == ["host-a", "host-b"]
    assert any(c["pivot_status"] == "budget_exhausted" for c in second["pivot_candidates"])


def test_count_first_still_blocks_oversized_pivot(tmp_path):
    rows = [anchor(), related(), row("extra", "host-b", A, B, ts=NEAR)]
    result = collect(setup(tmp_path, rows, row_budget=2))
    assert result["pivoted_hosts"] == []
    assert result["remaining_rows"] == 1
    entry = pivot_audit(result)[0]
    assert entry["status"] == "refinement_required"
    assert entry["matched_count"] == 2 and entry["returned_count"] == 0


def test_seed_dedup_does_not_hide_relationship_evidence(tmp_path):
    collector = setup(tmp_path, [anchor(), related()], initial_event_ids=["seed"])
    result = collect(collector)
    assert [e["event_id"] for e in result["raw_events"]] == ["related"]
    assert result["pivoted_hosts"] == ["host-b"]
    assert "seed" in collector.provenance


def test_security_signal_priority_over_other_network_activity(tmp_path):
    rows = [
        anchor(level=3), row("security", "host-a", A, C, level=12),
        related(), row("c-ref", "host-c", A, C),
    ]
    collector = setup(tmp_path, rows, max_pivot_hosts=1)
    result = collect(collector, gaps=["Need network activity"])
    assert result["pivoted_hosts"] == ["host-c"]
    assert result["pivot_candidates"][0]["candidate_host"] == "host-c"


def test_no_gaps_no_pivot_even_with_prior_candidates(tmp_path):
    collector = setup(tmp_path, [anchor(), related()], pivot_budget=0)
    first = collect(collector)
    assert first["pivot_candidates"]
    second = collect(collector, iteration=2, gaps=[])
    assert second["audit"] == [] and second["pivot_candidates"] == []
