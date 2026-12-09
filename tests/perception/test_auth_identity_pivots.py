"""Provider-qualified authentication references and bounded alternative anchors."""

import json

from test_collector_pivots import (
    HOSTS,
    NEAR,
    A,
    B,
    C,
    anchor,
    collect,
    pivot_audit,
    row,
    setup,
)

from verdict.layer1_perception.cross_host import HostInventory, discover_candidates
from verdict.layer1_perception.infrastructure_rank import classify_evidence


def inventory():
    result = HostInventory(HOSTS)
    for host, address in (("host-a", A), ("host-b", B), ("host-c", C)):
        result.register(host, address)
        result.register_alias(host, host + ".example.test")
    return result


def auth(event_id="auth", host="host-a", *, address="-", alias="host-b.example.test",
         kind="3", provider="Microsoft-Windows-Security-Auditing", event_type="4624", ts=NEAR):
    return event_id, "wazuh", host, ts, json.dumps({"rule": {"level": 12}, "data": {"win": {
        "system": {"providerName": provider, "eventID": event_type},
        "eventdata": {"ipAddress": address, "workstationName": alias, "logonType": kind},
    }}})


def as_event(record):
    return dict(zip(("event_id", "source", "host", "timestamp", "payload"), record, strict=True))


def test_verified_alias_and_provider_required():
    inv = inventory()
    good = discover_candidates([as_event(auth())], inv)
    assert good[0]["candidate_host"] == "host-b"
    assert good[0]["observations"][0]["evidence_kind"] == "remote_logon"
    assert not discover_candidates([as_event(auth(provider="Other"))], inv)
    assert not discover_candidates([as_event(auth(alias="unregistered"))], inv)


def test_local_logon_not_cross_host():
    assert not discover_candidates([as_event(auth(kind="5", address=B))], inventory())


def test_conflicting_address_and_alias_not_correlated():
    assert not discover_candidates([as_event(auth(address=C))], inventory())


def test_ambiguous_alias_rejected():
    inv = inventory()
    inv.register_alias("host-c", "host-b.example.test")
    assert not discover_candidates([as_event(auth())], inv)
    assert not inv.register_alias("host-a", "127.0.0.1")
    assert not inv.register_alias("outside", "external.example.test")


def test_auth_context_is_not_automatically_security_signal():
    event = json.loads(auth()[-1])
    event["rule"]["level"] = 3
    assert classify_evidence(event) == {"context": "other", "security_signal": False}


def test_alias_reciprocal_pivot(tmp_path):
    inv = HostInventory(HOSTS)
    inv.register_alias("host-a", "host-a.example.test")
    inv.register_alias("host-b", "host-b.example.test")
    rows = [auth(), auth("reply", "host-b", alias="host-a.example.test")]
    result = collect(setup(tmp_path, rows, inventory=inv))
    assert result["pivoted_hosts"] == ["host-b"]
    assert pivot_audit(result)[0]["peer_field"] == "auth_workstation"
    assert result["resolved_gaps"] == []


def test_mapped_ipv6_matches_reciprocal_query(tmp_path):
    result = collect(setup(tmp_path, [anchor(), row("reply", "host-b", "::ffff:" + A, B, ts=NEAR)]))
    assert result["pivoted_hosts"] == ["host-b"]


def test_second_disjoint_anchor_is_used_when_first_has_no_match(tmp_path):
    early = "2026-01-01T10:00:05.000000Z"
    late = "2026-01-01T10:04:45.000000Z"
    records = [anchor(ts=early), row("late-anchor", "host-a", A, B, ts=late, level=12),
               row("reply", "host-b", A, B, ts=late)]
    result = collect(setup(tmp_path, records))
    assert result["pivoted_hosts"] == ["host-b"]
    assert [x["anchor_event_id"] for x in pivot_audit(result)] == ["seed", "seed", "late-anchor"]
    assert result["remaining_pivots"] == 3


def test_conflicting_reciprocal_record_does_not_promote_host(tmp_path):
    rows = [auth(), auth("reply", "host-b", address=C, alias="host-a.example.test")]
    result = collect(setup(tmp_path, rows, inventory=inventory()))
    assert result["pivoted_hosts"] == []
    assert result["active_hosts"] == ["host-a"]
    assert {e["event_id"] for e in result["raw_events"]} == {"auth"}
    assert any("reply" in e["withheld_event_ids"] for e in pivot_audit(result))
