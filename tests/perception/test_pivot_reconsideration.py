"""Regression coverage for bounded reconsideration and infrastructure probes."""

import pytest
from test_auth_identity_pivots import as_event, auth
from test_collector_pivots import A, B, anchor, collect, pivot_audit, row, setup

from verdict.layer1_perception.query_guard import QueryGuardError

EARLY = "2026-01-01T10:00:05.000000Z"
LATE = "2026-01-01T10:04:45.000000Z"


def test_new_evidence_reopens_pair_only_in_new_window(tmp_path):
    rows = [anchor(ts=EARLY), row("late-anchor", "host-a", A, B, ts=LATE),
            row("reply", "host-b", A, B, ts=LATE)]
    collector = setup(tmp_path, rows)
    first = collect(collector)
    assert first["pivoted_hosts"] == []
    assert len(pivot_audit(first)) == 2
    second = collect(collector, iteration=2, gaps=["Need network activity"])
    assert second["pivoted_hosts"] == ["host-b"]
    assert [entry["anchor_event_id"] for entry in pivot_audit(second)] == ["late-anchor"]
    assert second["remaining_pivots"] < first["remaining_pivots"]
    assert len({entry["query_signature"] for entry in pivot_audit(first) + pivot_audit(second)}) == 3


def test_unchanged_pair_does_not_repeat(tmp_path):
    collector = setup(tmp_path, [anchor(ts=EARLY)])
    first = collect(collector)
    second = collect(collector, iteration=2)
    assert first["pivoted_hosts"] == second["pivoted_hosts"] == []
    assert second["pivot_candidates"][0]["pivot_status"] == "already_attempted"
    assert not pivot_audit(second)


def test_new_evidence_inside_attempted_window_does_not_repeat(tmp_path):
    collector = setup(tmp_path, [anchor(ts=EARLY), row("near-anchor", "host-a", A, B, ts=EARLY)])
    collect(collector)
    second = collect(collector, iteration=2, gaps=["Need network activity"])
    assert second["pivot_candidates"][0]["pivot_status"] == "no_new_anchor_window"
    assert not pivot_audit(second)


def test_explicitly_authorized_infrastructure_auth_probe(tmp_path):
    seed = anchor(level=3, app="dns")
    remote = auth("reply", "host-b", address=A, alias="unknown")
    collector = setup(tmp_path, [seed, remote], initial_events=[as_event(seed)],
                      infrastructure_probe_hosts={"host-b"})
    result = collect(collector, gaps=["Need authentication evidence"])
    assert result["pivoted_hosts"] == ["host-b"]
    assert [e["event_id"] for e in result["raw_events"]] == ["reply"]
    assert pivot_audit(result)[0]["pivot_mode"] == "authentication_probe"
    assert result["pivot_candidates"][0]["malicious_lateral_movement_confirmed"] is False
    assert result["resolved_gaps"] == []
    assert collector.infrastructure_probes_left == 0


def test_dns_alone_does_not_promote_infrastructure_host(tmp_path):
    seed = anchor(level=3, app="dns")
    collector = setup(tmp_path, [seed, row("reply", "host-b", A, B, app="dns")],
                      initial_events=[as_event(seed)], infrastructure_probe_hosts={"host-b"})
    result = collect(collector, gaps=["Need authentication evidence"])
    assert result["pivoted_hosts"] == []
    assert pivot_audit(result)
    assert not result["raw_events"]


def test_infrastructure_probe_requires_operator_scope(tmp_path):
    with pytest.raises(QueryGuardError):
        setup(tmp_path, [anchor()], infrastructure_probe_hosts={"outside"})
