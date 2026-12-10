"""
tests/layer1/test_layer1_real_run.py

New tests for the PID-reuse-safe lineage rule, hard/soft protection, entity
grouping and unique ids, plus the integration check that no real CALDERA attack
process is flagged as noise on the APT29 lab capture.

The CALDERA report is read ONLY here (tests), never by the pipeline.
If your old test_no_caldera_attack_event_is_flagged_noise matches attack events
by PID alone, delete it: Windows reuses PIDs, so it also counts benign processes
that happen to share an attack PID and fails for the wrong reason.
"""
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from verdict.layer1_perception.preprocessor import (
    NormalizedEvent,
    _is_external_ip,
    apply_noise_rules,
    apply_safety_override,
    ensure_unique_event_ids,
    group_events,
    load_jsonl,
    run_pipeline,
)

ROOT = Path(__file__).resolve().parents[2]
# Which captured runs the real-data tests use (no folder name is hard-coded).
#  - default: every folder under fixtures/ that has BOTH sanitized/events.jsonl and
#    ground-truth/caldera-report.sanitized.json (so a new run is picked up automatically;
#    the baseline run has no ground truth and is skipped);
#  - to test one run only, set VERDICT_RUN to its folder name or path (PowerShell):
#        $env:VERDICT_RUN = "fin7-run"
#        $env:VERDICT_RUN = "C:\\path\\to\\some-run"
FIXTURES = ROOT / "fixtures"


def _discover_runs():
    chosen = os.environ.get("VERDICT_RUN")
    if chosen:
        p = Path(chosen)
        if not p.is_absolute():
            p = FIXTURES / chosen if (FIXTURES / chosen).exists() else ROOT / chosen
        return [p]
    return sorted(
        d
        for d in FIXTURES.glob("*")
        if (d / "sanitized" / "events.jsonl").exists()
        and (d / "ground-truth" / "caldera-report.sanitized.json").exists()
    )


RUNS = _discover_runs()


BASE = datetime(2026, 11, 28, 20, 42, tzinfo=UTC)
SEL = "C:\\Tools\\deskapp\\selenium-manager.exe"
LINEAGE_RULE = [
    {
        "id": "benign-automation-lineage",
        "description": "allowlisted benign automation lineage",
        "source_types": ["wazuh_sysmon", "wazuh_security"],
        "match": "allowlisted_lineage",
        "override_soft_protection": True,
        "params": {"markers": ["ghosts.exe", "selenium-manager.exe", "deskapp"]},
    }
]


def ev(i, s, **kw):
    d = {
        "event_id": str(i),
        "ts": (BASE + timedelta(seconds=s)).isoformat(),
        "host": "h1",
        "source_type": "wazuh_sysmon",
        "event_kind": "process_create",
    }
    d.update(kw)
    return NormalizedEvent(**d)


# ---------- unit tests ----------


def test_external_ip_ignores_ipv6_local_and_private():
    for ip in (
        "fe80::0002",
        "ff02:0000:0000:0000:0000:0000:0000:0001",
        "fd00::1",
        "10.0.2.15",
        "172.16.5.5",
        "192.168.1.1",
        "100.64.1.1",
        None,
        "garbage",
    ):
        assert not _is_external_ip(ip), ip
    for ip in ("8.8.8.8", "100.0.1.1", "2607:f740::1"):
        assert _is_external_ip(ip), ip


def test_lineage_does_not_leak_through_pid_reuse():
    evs = [
        ev(
            "g1",
            1,
            process_id=1116,
            parent_process_id=11236,
            parent_process_name=SEL,
            process_name="cmd.exe",
            command_line="cmd /c wmic",
        ),
        ev("g1dns", 2, event_kind="dns_query", process_id=1116),
        ev(
            "a0",
            50,
            process_id=10440,
            parent_process_id=5,
            parent_process_name="C:\\Windows\\explorer.exe",
            process_name="C:\\Users\\Public\\agent.exe",
        ),
        # attack process REUSES pid 1116 later
        ev(
            "a1",
            60,
            process_id=1116,
            parent_process_id=10440,
            parent_process_name="C:\\Users\\Public\\agent.exe",
            process_name="cmd.exe",
            command_line="cmd /c whoami",
        ),
        ev("a1net", 61, event_kind="network_connection", process_id=1116),
    ]
    apply_safety_override(evs)
    apply_noise_rules(evs, LINEAGE_RULE)
    flags = {e.event_id: e.is_noise for e in evs}
    assert flags == {"g1": True, "g1dns": True, "a0": False, "a1": False, "a1net": False}


def test_events_of_a_marker_program_are_flagged_even_without_its_start_event():
    """e.g. file events of an allowlisted tool whose process started before the log began."""
    evs = [
        ev(
            "f1",
            10,
            event_kind="file_create",
            process_id=50,
            process_name="C:\\Tools\\deskapp\\selenium-manager.exe",
        ),
        ev(
            "f2",
            11,
            event_kind="file_create",
            process_id=51,
            process_name="C:\\Windows\\other.exe",
        ),
    ]
    apply_safety_override(evs)
    apply_noise_rules(evs, LINEAGE_RULE)
    assert evs[0].is_noise and not evs[1].is_noise


def test_soft_protection_needs_override_but_hard_protection_never_yields():
    anchor = ev("anchor", 5, rule_level=15, mitre_ids=["T1059"], event_kind="alert", process_id=1)
    soft = ev(
        "soft",
        4,
        process_id=11,
        parent_process_id=1,
        parent_process_name=SEL,
        process_name="cmd.exe",
    )
    hard = ev(
        "hard",
        4.5,
        process_id=12,
        parent_process_id=1,
        parent_process_name=SEL,
        process_name="powershell.exe",
        command_line="powershell -enc AAAA",
    )
    evs = [anchor, soft, hard]
    apply_safety_override(evs)
    assert soft._protected and not soft._hard_protected
    assert hard._hard_protected
    apply_noise_rules(evs, LINEAGE_RULE)
    assert soft.is_noise and not hard.is_noise
    soft.is_noise = False
    no_override = [dict(LINEAGE_RULE[0], override_soft_protection=False)]
    apply_noise_rules(evs, no_override)
    assert not soft.is_noise


def test_entity_grouping_separates_trees_and_keeps_time_mode_default():
    evs = [
        ev("e1", 0, process_id=5, process_name="C:\\Windows\\explorer.exe"),
        ev(
            "b",
            1,
            process_id=11,
            parent_process_id=5,
            parent_process_name="C:\\Windows\\explorer.exe",
            process_name="x.exe",
        ),
        ev(
            "c",
            2,
            process_id=12,
            parent_process_id=11,
            parent_process_name="x.exe",
            process_name="cmd.exe",
        ),
        ev(
            "d",
            3,
            process_id=21,
            parent_process_id=5,
            parent_process_name="C:\\Windows\\explorer.exe",
            process_name="y.exe",
        ),
        ev(
            "e",
            4,
            process_id=22,
            parent_process_id=21,
            parent_process_name="y.exe",
            process_name="whoami.exe",
        ),
    ]
    assert len(group_events(evs, [])) == 1  # old time mode unchanged
    sets = [set(g.event_ids) for g in group_events(evs, [], mode="entity")]
    assert {"b", "c"} in sets and {"d", "e"} in sets  # siblings not merged via explorer.exe


def test_event_ids_made_unique():
    evs = [ev("x", 0), ev("x", 1), ev("y", 2), ev("x", 3)]
    assert ensure_unique_event_ids(evs) == 2
    assert [e.event_id for e in evs] == ["x", "x#1", "y", "x#2"]


# ---------- integration on the real APT29 capture ----------


def _parse_time(v):
    if not v:
        return None
    try:
        dt = datetime.fromisoformat(str(v))
        return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()
    except ValueError:
        return None


def _report_path(run_dir):
    """Prefer the sanitized report; fall back to a local-only copy (never committed)
    named caldera-report.local.json when the sanitized one is missing or empty."""
    gt = run_dir / "ground-truth"
    sanitized = gt / "caldera-report.sanitized.json"
    if sanitized.exists() and sanitized.stat().st_size > 100:
        return sanitized
    return gt / "caldera-report.local.json"


def _read_key(report_path):
    """-> (steps [(pid, first_time, last_time)], agent_pids). first/last = earliest/latest of
    delegated, agent_reported_time and run (the process starts somewhere in that span)."""
    report = json.loads(report_path.read_text(encoding="utf-8-sig"))
    steps, agent_pids = [], set()
    for agent in (report.get("steps") or {}).values():
        for st in (agent or {}).get("steps") or []:
            try:
                pid = int(st.get("pid"))
            except (TypeError, ValueError):
                continue
            times = [
                t
                for t in (
                    _parse_time(st.get(k))
                    for k in ("delegated", "agent_reported_time", "run", "finish")
                )
                if t is not None
            ]
            steps.append((pid, min(times) if times else None, max(times) if times else None))
    hg = report.get("host_group") or []
    for agent in (hg.values() if isinstance(hg, dict) else hg):
        try:
            agent_pids.add(int((agent or {}).get("pid")))
        except (TypeError, ValueError):
            pass
    return steps, agent_pids


@pytest.mark.parametrize("run_dir", RUNS, ids=[r.name for r in RUNS])
def test_no_caldera_attack_process_is_flagged_noise(run_dir):
    events_file = run_dir / "sanitized" / "events.jsonl"
    report_file = _report_path(run_dir)
    assert report_file.exists(), f"no usable CALDERA report in {run_dir / 'ground-truth'}"
    raw = load_jsonl(events_file)
    normalized, _groups = run_pipeline(raw)
    steps, agent_pids = _read_key(report_file)
    assert steps and agent_pids, "could not read steps / agent pid from the CALDERA report"

    by_pid = {}
    for e in normalized:
        inst = getattr(e, "_instance", None)
        if inst is not None:
            by_pid.setdefault(inst[1], {}).setdefault(inst, []).append(e)

    checked, wrongly_flagged = 0, set()
    for pid, t0, t1 in steps:
        for inst, evs in by_pid.get(pid, {}).items():
            if t0 is not None and not (t0 - 10 <= inst[2] <= t1 + 90):
                continue
            parents = {
                e._parent_instance[1] for e in evs if getattr(e, "_parent_instance", None)
            }
            if not (parents & agent_pids):
                continue  # a different process that merely reuses this pid
            checked += 1
            wrongly_flagged.update(e.event_id for e in evs if e.is_noise)
    assert checked > 0, "no CALDERA attack process could be tied to the agent"
    assert not wrongly_flagged, f"{len(wrongly_flagged)} attack events flagged as noise"


@pytest.mark.parametrize("run_dir", RUNS, ids=[r.name for r in RUNS])
def test_real_run_produces_groups_and_flags_noise(run_dir):
    events_file = run_dir / "sanitized" / "events.jsonl"
    raw = load_jsonl(events_file)
    normalized, groups = run_pipeline(raw)
    assert len({e.event_id for e in normalized}) == len(normalized)
    assert any(e.is_noise for e in normalized), "no event was flagged as noise"
    assert len(groups) > 1
    grouped = sum(len(g.event_ids) for g in groups)
    assert grouped == sum(1 for e in normalized if not e.is_noise and e.ts)