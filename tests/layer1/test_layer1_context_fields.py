"""
tests/layer1/test_layer1_context_fields.py

The context fields (Windows provider / event code, Suricata signature, DNS / TLS / HTTP names) are
filled from the raw event, and the suricata-stats rule also flags stats near a high-level alert.
"""
from datetime import UTC, datetime, timedelta

from verdict.layer1_perception.preprocessor import (
    NormalizedEvent,
    apply_noise_rules,
    apply_safety_override,
    load_noise_rules,
    normalize,
)

FM = {"common": {"timestamp": "timestamp", "host": "agent.name"}}


def test_suricata_fields_are_filled():
    raw = {"timestamp": "2026-12-05T12:00:00.000+0000", "agent": {"name": "ws-01"}, "id": "1",
           "location": "C:\\Program Files\\Suricata\\log\\eve.json",
           "data": {"event_type": "alert", "dest_ip": "10.0.0.5",
                    "alert": {"signature": "TEST signature", "signature_id": 2001, "category": "Misc activity"},
                    "dns": {"rrname": "example.test"}, "tls": {"sni": "tls.example.test"},
                    "http": {"hostname": "web.example.test"}}}
    e = normalize(raw, FM)
    assert e.source_type == "suricata"
    assert (e.signature, e.signature_id, e.signature_category) == ("TEST signature", "2001", "Misc activity")
    assert (e.dns_query, e.tls_sni, e.http_host) == ("example.test", "tls.example.test", "web.example.test")


def test_windows_provider_and_event_code_are_filled():
    raw = {"timestamp": "2026-12-05T12:00:00.000+0000", "agent": {"name": "ws-01"}, "id": "2",
           "location": "EventChannel",
           "data": {"win": {"system": {"providerName": "Service Control Manager", "eventID": "7036"}}}}
    e = normalize(raw, FM)
    assert (e.provider, e.event_code) == ("Service Control Manager", "7036")


def test_missing_context_fields_stay_empty():
    e = normalize({"timestamp": "2026-12-05T12:00:00.000+0000", "agent": {"name": "h"}, "id": "3"}, FM)
    assert e.provider is None and e.signature is None and e.dns_query is None


def test_suricata_stats_near_a_high_level_alert_is_still_flagged():
    base = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    anchor = NormalizedEvent(event_id="a", ts=base.isoformat(), host="h", source_type="wazuh_sysmon",
                             event_kind="alert", rule_level=15, mitre_ids=["T1059"])
    stats = NormalizedEvent(event_id="s", ts=(base + timedelta(seconds=5)).isoformat(), host="h",
                            source_type="suricata", event_kind="stats")
    apply_safety_override([anchor, stats])
    assert stats._protected and not stats._hard_protected      # protected only by being near the alert
    apply_noise_rules([anchor, stats], load_noise_rules())
    assert stats.is_noise and not anchor.is_noise
