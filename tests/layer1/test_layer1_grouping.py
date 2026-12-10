"""
tests/layer1/test_layer1_grouping.py

Entity-group time segmentation: a long-running parent (e.g. an attack agent running steps for
an hour) must not become one huge group. Synthetic events, no fixtures needed.
"""
from datetime import UTC, datetime, timedelta

from verdict.layer1_perception.preprocessor import (
    GROUP_MAX_EVENTS,
    GROUP_MAX_SPAN_SECONDS,
    GROUP_SPLIT_GAP_SECONDS,
    NormalizedEvent,
    group_events,
)

BASE = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


def ev(i, s, **kw):
    d = {"event_id": str(i), "ts": (BASE + timedelta(seconds=s)).isoformat(), "host": "h1",
             "source_type": "wazuh_sysmon", "event_kind": "process_create"}
    d.update(kw)
    return NormalizedEvent(**d)


def agent_run(steps, gap, start=0):
    """One agent process (pid 1) starting `steps` child processes every `gap` seconds."""
    evs = [ev("agent", start, process_id=1, process_name="C:\\x\\agent.exe", parent_process_id=0,
              parent_process_name="C:\\Windows\\services.exe")]
    for n in range(steps):
        evs.append(ev(f"s{n}", start + 5 + n * gap, process_id=100 + n, parent_process_id=1,
                      parent_process_name="C:\\x\\agent.exe", process_name="C:\\Windows\\cmd.exe"))
    return evs


def span(g):
    a = datetime.fromisoformat(g.start_ts)
    b = datetime.fromisoformat(g.end_ts)
    return (b - a).total_seconds()


def test_long_running_agent_is_not_one_huge_group():
    evs = agent_run(steps=120, gap=30)                 # 1 hour of steps, 30 s apart
    groups = group_events(evs, [], mode="entity")
    assert len(groups) > 1
    assert all(span(g) <= GROUP_MAX_SPAN_SECONDS for g in groups)
    assert all(len(g.event_ids) <= GROUP_MAX_EVENTS for g in groups)
    assert sum(len(g.event_ids) for g in groups) == len(evs)          # nothing lost or duplicated
    assert any("time_segmented" in g.group_reason for g in groups)


def test_pause_inside_a_group_starts_a_new_group():
    evs = agent_run(steps=3, gap=10) + [
        ev("late", 5 + 2 * 10 + GROUP_SPLIT_GAP_SECONDS + 60, process_id=999, parent_process_id=1,
           parent_process_name="C:\\x\\agent.exe", process_name="C:\\Windows\\cmd.exe")]
    groups = group_events(evs, [], mode="entity")
    sets = [set(g.event_ids) for g in groups]
    assert {"late"} in sets
    assert {"agent", "s0", "s1", "s2"} in sets


def test_event_count_cap():
    evs = [ev("agent", 0, process_id=1, process_name="C:\\x\\agent.exe")] + [
        ev(f"d{n}", 1 + n * 0.01, event_kind="dns_query", process_id=1) for n in range(GROUP_MAX_EVENTS + 50)]
    groups = group_events(evs, [], mode="entity")
    assert all(len(g.event_ids) <= GROUP_MAX_EVENTS for g in groups)
    assert sum(len(g.event_ids) for g in groups) == len(evs)


def test_default_time_mode_is_not_segmented():
    groups = group_events(agent_run(steps=120, gap=30), [])           # old default mode
    assert len(groups) == 1
