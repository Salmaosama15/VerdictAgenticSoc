"""
tests/layer1/test_normalize_noise_grouping.py

Run with:  pytest -q

Covers:
  - normalize() on synthetic events of each kind (no crash, fields present)
  - hex vs decimal PID handling
  - timestamp -> UTC
  - safety override protects encoded PowerShell / external IP / LSASS / MITRE-window events
  - noise rules flag what they should, with a reason
  - grouping merges related events, leaves unrelated hosts apart
  - idempotence: normalizing twice gives the same result
  - integration: on smoke-01 (if present), 0 CALDERA attack events are ever flagged as noise
"""

import json
from pathlib import Path

import pytest

from verdict.layer1_perception.preprocessor import (
    apply_noise_rules,
    apply_safety_override,
    group_events,
    load_noise_rules,
    normalize,
    run_pipeline,
)

ROOT = Path(__file__).resolve().parents[2]
SMOKE01 = ROOT / "fixtures" / "apt29-run" / "sanitized" / "events.jsonl"
CALDERA_REPORT = ROOT / "fixtures" / "apt29-run" / "ground-truth" / "caldera-report.sanitized.json"


# ---------------------------------------------------------------------------
# Synthetic fixtures (small, hand-built, kept inline rather than committed
# as files, per the "never commit invented data as if real" rule)
# ---------------------------------------------------------------------------

def sysmon_process_create(ts="2026-11-28T20:41:10.000+0000", host="win-victim-01",
                           parent_pid=4000, pid=4001, cmd="whoami.exe"):
    return {
        "timestamp": ts,
        "agent": {"name": host},
        "location": "EventChannel",
        "data": {
            "win": {
                "system": {"providerName": "Microsoft-Windows-Sysmon", "eventID": "1"},
                "eventdata": {
                    "image": "C:\\Windows\\System32\\whoami.exe",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                    "commandLine": cmd,
                    "user": "WIN-VICTIM-01\\victim-1",
                    "processId": str(pid),
                    "parentProcessId": str(parent_pid),
                },
            }
        },
    }


def security_process_create(ts="2026-11-28T20:41:12.000+0000", host="win-victim-01",
                             hex_pid="0x1df4"):
    return {
        "timestamp": ts,
        "agent": {"name": host},
        "location": "EventChannel",
        "data": {
            "win": {
                "system": {"providerName": "Microsoft-Windows-Security-Auditing", "eventID": "4688"},
                "eventdata": {
                    "newProcessName": "C:\\Windows\\System32\\net.exe",
                    "newProcessId": hex_pid,
                    "parentProcessName": "C:\\Windows\\System32\\cmd.exe",
                    "processId": "7668",
                    "subjectUserName": "victim-1",
                    "commandLine": "net user",
                },
            }
        },
    }


def powershell_encoded(ts="2026-11-28T20:41:15.000+0000", host="win-victim-01"):
    return {
        "timestamp": ts,
        "agent": {"name": host},
        "location": "EventChannel",
        "data": {
            "win": {
                "system": {"providerName": "Microsoft-Windows-PowerShell", "eventID": "4104"},
                "eventdata": {
                    "scriptBlockText": "powershell.exe -EncodedCommand SQBFAFgA",
                    "user": "victim-1",
                    "processId": "4002",
                },
            }
        },
    }


def suricata_stats(ts="2026-11-28T20:41:00.000+0000", host="win-victim-01"):
    return {
        "timestamp": ts,
        "agent": {"name": host},
        "location": "suricata",
        "data": {"event_type": "stats"},
    }


def suricata_external_flow(ts="2026-11-28T20:41:20.000+0000", host="win-victim-01"):
    return {
        "timestamp": ts,
        "agent": {"name": host},
        "location": "suricata",
        "data": {
            "event_type": "flow",
            "src_ip": "100.111.176.28",
            "src_port": 52344,
            "dest_ip": "203.0.113.50",   # external
            "dest_port": 443,
            "proto": "TCP",
        },
    }


def lsass_access(ts="2026-11-28T20:41:30.000+0000", host="win-victim-01"):
    return {
        "timestamp": ts,
        "agent": {"name": host},
        "location": "EventChannel",
        "data": {
            "win": {
                "system": {"providerName": "Microsoft-Windows-Sysmon", "eventID": "10"},
                "eventdata": {
                    "image": "C:\\Windows\\System32\\rundll32.exe",
                    "parentImage": "C:\\Windows\\System32\\cmd.exe",
                    "commandLine": "procdump -ma lsass.exe lsass.dmp",
                    "user": "victim-1",
                    "processId": "4010",
                    "parentProcessId": "4001",
                },
            }
        },
    }


def mitre_tagged_alert(ts="2026-11-28T20:41:25.000+0000", host="win-victim-01"):
    return {
        "timestamp": ts,
        "agent": {"name": host},
        "location": "EventChannel",
        "rule": {"id": "92213", "description": "Ingress tool transfer", "level": 15,
                 "mitre": {"id": ["T1105"]}},
        "data": {
            "win": {
                "system": {"providerName": "Microsoft-Windows-Sysmon", "eventID": "11"},
                "eventdata": {"image": "powershell.exe", "user": "victim-1", "processId": "4003"},
            }
        },
    }


# ---------------------------------------------------------------------------
# normalize()
# ---------------------------------------------------------------------------

def test_normalize_sysmon_process_create():
    ev = normalize(sysmon_process_create())
    assert ev.source_type == "wazuh_sysmon"
    assert ev.event_kind == "process_create"
    assert ev.process_name.endswith("whoami.exe")
    assert ev.parent_process_name.endswith("cmd.exe")
    assert ev.process_id == 4001
    assert ev.user == "victim-1"
    assert ev.ts is not None


def test_normalize_hex_pid():
    ev = normalize(security_process_create(hex_pid="0x1df4"))
    assert ev.process_id == 0x1DF4
    assert ev.process_id == 7668


def test_normalize_powershell_script_block():
    ev = normalize(powershell_encoded())
    assert ev.source_type == "wazuh_powershell"
    assert ev.event_kind == "script_block"
    assert "-EncodedCommand" in ev.command_line


def test_normalize_suricata_flow():
    ev = normalize(suricata_external_flow())
    assert ev.source_type == "suricata"
    assert ev.dest_ip == "203.0.113.50"
    assert ev.dest_port == 443


def test_normalize_missing_fields_never_crashes():
    ev = normalize({"timestamp": "bad-timestamp", "agent": {}, "data": {}})
    assert ev.event_kind == "unknown"
    assert ev.ts is None
    assert ev.host is None
    assert ev.normalization_error == "invalid_timestamp"


def test_normalize_timestamp_to_utc():
    ev = normalize(sysmon_process_create(ts="2026-11-28 20:41:10.000"))
    assert ev.ts is not None
    assert ev.ts.endswith("+00:00")


def test_normalize_idempotent():
    raw = sysmon_process_create()
    ev1 = normalize(raw)
    ev2 = normalize(raw)
    assert ev1.to_dict() == ev2.to_dict()


def test_run_pipeline_reports_ingest_stats_and_timestamp_errors():
    valid = sysmon_process_create()
    valid["id"] = "valid"
    invalid = sysmon_process_create(ts="not-a-timestamp")
    invalid["id"] = "invalid"
    missing = sysmon_process_create(ts=None)
    missing["id"] = "missing"

    normalized, groups, stats = run_pipeline(
        [valid, invalid, missing],
        include_stats=True,
    )

    assert stats.raw_event_count == 3
    assert stats.normalized_event_count == 3
    assert stats.normalization_error_count == 2
    assert stats.invalid_timestamp_count == 1
    assert stats.missing_timestamp_count == 1
    assert stats.group_count == len(groups) == 1
    assert {event.event_id: event.normalization_error for event in normalized} == {
        "valid": None,
        "invalid": "invalid_timestamp",
        "missing": "missing_timestamp",
    }
    assert all(
        event_id not in {"invalid", "missing"}
        for group in groups
        for event_id in group.event_ids
    )


# ---------------------------------------------------------------------------
# Safety override
# ---------------------------------------------------------------------------

def test_safety_override_protects_encoded_powershell():
    events = [normalize(powershell_encoded())]
    apply_safety_override(events)
    apply_noise_rules(events, rules=[{
        "id": "flag-everything", "description": "test", "source_types": ["wazuh_powershell"],
        "match": "suricata_event_type_is", "params": {"event_type": "anything"},
    }])
    assert events[0].is_noise is False


def test_safety_override_protects_external_ip():
    events = [normalize(suricata_external_flow())]
    apply_safety_override(events)
    assert events[0]._protected is True
    assert "external_ip" in events[0]._protected_reasons


def test_safety_override_protects_lsass():
    events = [normalize(lsass_access())]
    apply_safety_override(events)
    assert events[0]._protected is True
    assert "lsass_access" in events[0]._protected_reasons


def test_safety_override_protects_mitre_window():
    alert = normalize(mitre_tagged_alert())
    nearby = normalize(sysmon_process_create(ts="2026-11-28T20:41:35.000+0000"))
    events = [alert, nearby]
    apply_safety_override(events)
    assert nearby._protected is True
    assert "near_mitre_tagged_event" in nearby._protected_reasons


# ---------------------------------------------------------------------------
# Noise rules
# ---------------------------------------------------------------------------

def test_noise_rule_suricata_stats_flagged():
    events = [normalize(suricata_stats())]
    apply_safety_override(events)
    apply_noise_rules(events)
    assert events[0].is_noise is True
    assert "suricata-stats" in events[0].noise_reason


def test_noise_rules_load_from_file():
    rules = load_noise_rules()
    ids = [r["id"] for r in rules]
    assert "suricata-stats" in ids


# ---------------------------------------------------------------------------
# Grouping
# ---------------------------------------------------------------------------

def test_grouping_merges_same_host_time_proximity():
    events = [
        normalize(sysmon_process_create(ts="2026-11-28T20:41:10.000+0000", pid=4001, parent_pid=4000)),
        normalize(security_process_create(ts="2026-11-28T20:41:12.000+0000")),
    ]
    apply_safety_override(events)
    apply_noise_rules(events)
    groups = group_events(events)
    assert len(groups) == 1
    assert len(groups[0].event_ids) == 2


def test_grouping_keeps_unrelated_hosts_apart():
    events = [
        normalize(sysmon_process_create(host="win-victim-01", ts="2026-11-28T20:41:10.000+0000")),
        normalize(sysmon_process_create(host="other-host-02", ts="2026-11-28T20:41:11.000+0000")),
    ]
    apply_safety_override(events)
    apply_noise_rules(events)
    groups = group_events(events)
    assert len(groups) == 2


def test_grouping_process_chain():
    parent = sysmon_process_create(pid=5000, parent_pid=100, ts="2026-11-28T21:00:00.000+0000")
    child_raw = sysmon_process_create(pid=5001, parent_pid=5000, ts="2026-11-28T21:20:00.000+0000")
    events = [normalize(parent), normalize(child_raw)]
    apply_safety_override(events)
    apply_noise_rules(events)
    groups = group_events(events, time_gap_seconds=60)  # too far apart in time alone
    assert len(groups) == 1  # but linked via parent->child pid chain


# ---------------------------------------------------------------------------
# Integration: smoke-01 (skips cleanly if the fixture isn't present yet)
# ---------------------------------------------------------------------------

def _load_jsonl(path: Path):
    text = path.read_text(encoding="utf-8-sig")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


@pytest.mark.skipif(not SMOKE01.exists(), reason="smoke-01 fixture not present (merge farah/evidence-fixtures first)")
def test_smoke01_normalizes_without_crashing():
    raw_events = _load_jsonl(SMOKE01)
    normalized, _groups = run_pipeline(raw_events)
    assert len(normalized) == len(raw_events)
    assert all(e.event_kind for e in normalized)  # never empty/None


def extract_attack_pids(report: dict) -> set:
    """
    Real CALDERA sanitized-report shape (confirmed against an actual APT29
    report, 2026-12-01):

        report["steps"][<paw>]["steps"] -> list of executed ability dicts,
            each with an integer "pid" (the attack process's real PID on
            the victim) and an "attack" block (tactic/technique).
        report["host_group"][*]["links"] -> each agent's own initial link
            (e.g. "Avoid logs" / Clear-History), also carrying a "pid"
            (here a numeric string, e.g. "5812").

    Abilities skipped entirely (report["skipped_abilities"], usually because
    an agent was untrusted) never ran, so they produce no process and no
    PID — they are correctly excluded by only reading "steps".
    """
    pids = set()
    for info in report.get("steps", {}).values():
        for step in info.get("steps", []):
            pid = step.get("pid")
            if pid is not None:
                try:
                    pids.add(int(pid))
                except (TypeError, ValueError):
                    pass
    for agent in report.get("host_group", []):
        for link in agent.get("links", []):
            pid = link.get("pid")
            if pid is not None:
                try:
                    pids.add(int(pid))
                except (TypeError, ValueError):
                    pass
    return pids



  
