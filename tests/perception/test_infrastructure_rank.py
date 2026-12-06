
"""Tests for infrastructure-aware ranking."""
from verdict.layer1_perception.cross_host import HostInventory

from verdict.layer1_perception.infrastructure_rank import (
    discover_ranked_candidates,
)
from verdict.layer1_perception.infrastructure_rank import (
    classify_evidence,
    rank_candidates,
)


def make_candidate(host, ids):

    return {
        "observed_on": "host-a",
        "candidate_host": host,
        "evidence_ids": ids,
        "support_count": len(ids),
        "status": "unverified",
    }


def test_dns_event():

    payload = {
        "data": {
            "event_type": "dns",
            "dest_port": 51197,
        }
    }

    result = classify_evidence(payload)

    assert result["context"] == "infrastructure"
    assert result["security_signal"] is False


def test_dns_flow():

    payload = {
        "data": {
            "event_type": "flow",
            "app_proto": "dns",
            "dest_port": 53,
        }
    }

    assert classify_evidence(payload)["context"] == (
        "infrastructure"
    )


def test_port_alone_not_sufficient():

    payload = {
        "data": {
            "event_type": "flow",
            "dest_port": 53,
        }
    }

    assert classify_evidence(payload)["context"] == "unknown"


def test_dns_security_alert_preserved():

    payload = {
        "data": {
            "event_type": "alert",
            "app_proto": "dns",
        }
    }

    result = classify_evidence(payload)

    assert result["context"] == "infrastructure"
    assert result["security_signal"] is True


def test_high_severity_dns_preserved():

    payload = {
        "data": {
            "event_type": "dns",
        },
        "rule": {
            "level": 12,
        },
    }

    assert classify_evidence(payload)["security_signal"]


def test_mitre_signal_preserved():

    payload = {
        "rule": {
            "mitre": {
                "id": ["T1059"],
            }
        }
    }

    assert classify_evidence(payload)["security_signal"]


def test_missing_fields():

    result = classify_evidence({})

    assert result["context"] == "unknown"
    assert result["security_signal"] is False


def test_volume_does_not_dominate():

    evidence = {
        f"dns-{i}": {
            "payload": {
                "data": {
                    "event_type": "dns",
                }
            }
        }
        for i in range(100)
    }

    evidence["alert-1"] = {
        "payload": {
            "data": {
                "event_type": "alert",
            }
        }
    }

    candidates = [
        make_candidate(
            "service-host",
            [f"dns-{i}" for i in range(100)],
        ),
        make_candidate(
            "host-b",
            ["alert-1"],
        ),
    ]

    ranked = rank_candidates(candidates, evidence)

    assert ranked[0]["candidate_host"] == "host-b"

    assert ranked[0]["priority_tier"] == 1
    assert ranked[1]["priority_tier"] == 4

    assert ranked[1]["support_count"] == 100

    assert len(ranked[1]["evidence_ids"]) == 100

    assert ranked[1]["status"] == "unverified"


def test_unknown_evidence_not_discarded():

    candidates = [
        make_candidate("host-b", ["missing"])
    ]

    ranked = rank_candidates(candidates, {})

    assert ranked[0]["priority_tier"] == 3
    assert ranked[0]["missing_evidence_count"] == 1

    assert ranked[0]["evidence_ids"] == ["missing"]


def test_original_candidate_not_modified():

    candidates = [
        make_candidate("host-b", ["e1"])
    ]

    evidence = {
        "e1": {
            "payload": {
                "data": {
                    "event_type": "dns",
                }
            }
        }
    }

    rank_candidates(candidates, evidence)

    assert "priority_tier" not in candidates[0]


def test_identified_other_communication():

    payload = {
        "data": {
            "event_type": "tls",
            "app_proto": "tls",
        }
    }

    assert classify_evidence(payload)["context"] == "other"


def test_combined_discovery_and_ranking():

    inventory = HostInventory({
        "host-a",
        "host-b",
        "service-host",
    })

    inventory.register("host-a", "192.0.2.10")
    inventory.register("host-b", "192.0.2.20")
    inventory.register("service-host", "192.0.2.30")

    evidence = {}

    for i in range(20):

        event_id = f"dns-{i}"

        evidence[event_id] = {
            "event_id": event_id,
            "source": "wazuh",
            "host": "host-a",
            "timestamp": "2026-01-01T10:00:00Z",
            "payload": {
                "data": {
                    "event_type": "dns",
                    "dest_ip": "192.0.2.30",
                    "dest_port": 53,
                }
            },
        }

    evidence["security-1"] = {
        "event_id": "security-1",
        "source": "wazuh",
        "host": "host-a",
        "timestamp": "2026-01-01T10:00:01Z",
        "payload": {
            "data": {
                "event_type": "alert",
                "dest_ip": "192.0.2.20",
            }
        },
    }

    ranked = discover_ranked_candidates(
        evidence,
        inventory,
    )

    assert len(ranked) == 2

    assert ranked[0]["candidate_host"] == "host-b"
    assert ranked[0]["priority_tier"] == 1

    assert ranked[1]["candidate_host"] == "service-host"
    assert ranked[1]["priority_tier"] == 4

    assert ranked[1]["support_count"] == 20

    assert len(ranked[1]["evidence_ids"]) == 20

    assert all(
        item["status"] == "unverified"
        for item in ranked
    )

