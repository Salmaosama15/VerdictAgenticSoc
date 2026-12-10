"""
tests/layer1/test_layer1_baseline.py

Tests for baseline-fingerprint noise matching (synthetic events; no fixtures needed).
"""
from datetime import UTC, datetime, timedelta

from verdict.layer1_perception.preprocessor import (
    NormalizedEvent,
    apply_noise_rules,
    apply_safety_override,
    build_baseline_fingerprints,
    process_fingerprint,
)

BASE = datetime(2026, 11, 28, 21, 40, tzinfo=UTC)


def proc(i, name, cmd, parent="x.exe", source="wazuh_sysmon", **kw):
    d = {"event_id": str(i), "ts": (BASE + timedelta(seconds=i)).isoformat(), "host": "h1",
             "source_type": source, "event_kind": "process_create", "process_name": name,
             "command_line": cmd, "parent_process_name": parent, "process_id": 100 + i}
    d.update(kw)
    return NormalizedEvent(**d)


def rule(fps):
    return [{"id": "matches-benign-baseline", "description": "baseline",
             "source_types": ["wazuh_sysmon", "wazuh_security"],
             "match": "matches_baseline_fingerprint", "override_soft_protection": True,
             "params": {"fingerprints": fps, "never_flag_level": 10}}]


def flagged(ev, fps):
    apply_safety_override([ev])
    apply_noise_rules([ev], rule(fps))
    return ev.is_noise


def test_fingerprint_ignores_pid_parent_and_case():
    a = proc(1, "C:\\Windows\\System32\\CMD.exe", 'cmd /c   dir', parent="a.exe")
    b = proc(2, "C:\\Windows\\SysWOW64\\cmd.exe", "CMD /C dir", parent="b.exe")
    assert process_fingerprint(a) == process_fingerprint(b)


def test_fingerprint_blanks_changing_values():
    a = proc(1, "a.exe", "a.exe -id 12345678 --guid 123e4567-e89b-12d3-a456-426614174000")
    b = proc(2, "a.exe", "a.exe -id 87654321 --guid 00000000-0000-0000-0000-000000000000")
    assert process_fingerprint(a) == process_fingerprint(b)


def test_only_process_starts_have_fingerprints():
    e = proc(1, "a.exe", "a.exe", event_kind="dns_query")
    assert process_fingerprint(e) is None
    assert build_baseline_fingerprints([e]) == {}


def test_identical_behaviour_is_flagged_whatever_started_it():
    base = proc(1, "C:\\Windows\\cmd.exe", 'cmd /c "wmic os get osarchitecture"')
    fps = build_baseline_fingerprints([base])
    new = proc(50, "C:\\Windows\\SysWOW64\\cmd.exe", 'cmd /c "wmic os get osarchitecture"', parent="other.exe")
    assert flagged(new, fps)


def test_unseen_command_is_kept():
    fps = build_baseline_fingerprints([proc(1, "cmd.exe", "cmd /c hostname")])
    assert not flagged(proc(50, "cmd.exe", "cmd /c whoami /all"), fps)


def test_high_severity_is_kept_even_if_in_baseline():
    ev = proc(1, "svchost.exe", "svchost -k netsvcs", rule_level=12, mitre_ids=["T1055"])
    assert not flagged(ev, build_baseline_fingerprints([ev]))


def test_encoded_powershell_is_kept_even_if_in_baseline():
    ev = proc(1, "powershell.exe", "powershell -enc SQBFAFgA")
    assert not flagged(ev, build_baseline_fingerprints([ev]))


def test_missing_baseline_file_does_nothing():
    ev = proc(1, "cmd.exe", "cmd /c hostname")
    r = [{"id": "x", "description": "x", "source_types": ["wazuh_sysmon"],
          "match": "matches_baseline_fingerprint",
          "params": {"baseline_file": "does_not_exist.json"}}]
    apply_noise_rules([ev], r)
    assert not ev.is_noise


# ---------- scheduled inventory / compliance scans ----------

def test_inventory_and_compliance_scans_are_classified_but_not_flagged_as_noise():
    """They are labelled for clarity, but never hidden: inventory snapshots can list attacker
    processes and connections, so no rule flags them by default."""
    from verdict.layer1_perception.preprocessor import load_noise_rules, normalize
    fm = {"common": {"timestamp": "timestamp", "host": "agent.name"}}
    sca = {"timestamp": "2026-12-05T12:00:00.000+0000", "agent": {"name": "ws-01"}, "id": "1",
           "decoder": {"name": "sca"}, "location": "sca", "data": {"sca": {"type": "check"}}}
    sysc = dict(sca, id="2", decoder={"name": "syscollector"}, location="syscollector")
    e1, e2 = normalize(sca, fm), normalize(sysc, fm)
    assert (e1.source_type, e1.event_kind) == ("wazuh_inventory", "compliance_scan")
    assert (e2.source_type, e2.event_kind) == ("wazuh_inventory", "inventory_scan")
    apply_safety_override([e1, e2])
    apply_noise_rules([e1, e2], load_noise_rules())
    assert not e1.is_noise and not e2.is_noise
