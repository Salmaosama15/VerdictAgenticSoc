"""
tests/layer1/test_layer1_start.py

start_layer1.py stores normalized events and incident groups in the collector's raw_events table:
counts match, the collector's query path finds them, re-running replaces instead of duplicating,
and other rows in the same table (e.g. raw Wazuh events) are left alone.
"""
import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from verdict.layer1_perception.collector import (
    connect,
    make_event,
    query_events,
    save_events,
)
from verdict.layer1_perception.preprocessor import NormalizedEvent, group_events

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("start_layer1", ROOT / "scripts" / "start_layer1.py")
start_layer1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(start_layer1)

BASE = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


def ev(i, s, **kw):
    d = {"event_id": str(i), "ts": (BASE + timedelta(seconds=s)).isoformat(), "host": "h1",
             "source_type": "wazuh_sysmon", "event_kind": "process_create"}
    d.update(kw)
    return NormalizedEvent(**d)


def sample():
    evs = [
        ev("a", 0, process_id=1, process_name="C:\\x\\a.exe"),
        ev("b", 5, process_id=2, parent_process_id=1, parent_process_name="C:\\x\\a.exe", process_name="cmd.exe"),
        ev("n", 6, process_id=3, process_name="noise.exe", is_noise=True, noise_reason="test: noise"),
        ev("nots", 7, process_id=4, ts=None),
    ]
    groups = group_events([e for e in evs if e.ts], [], mode="entity")
    return [e.to_dict() for e in evs], [g.to_dict() for g in groups]


def count(conn, source):
    return conn.execute("SELECT COUNT(*) FROM raw_events WHERE source=?", (source,)).fetchone()[0]


def test_store_counts_query_and_skip_without_timestamp(tmp_path):
    conn = connect(str(tmp_path / "t.db"))
    events, groups = sample()
    c = start_layer1.store_run(conn, "run1", events, groups)
    assert c["events_new"] == 3 and c["events_skipped"] == 1
    assert c["groups_new"] == len(groups)
    assert count(conn, "normalized") == 3 and count(conn, "incident_group") == len(groups)
    found = query_events(conn, "h1", "2026-12-05T11:59:00+00:00", "2026-12-05T12:01:00+00:00", source="normalized")
    assert len(found) == 3
    payload = json.loads(found[0].payload)
    assert payload["run"] == "run1" and "is_noise" in payload


def test_running_again_replaces_and_other_rows_are_untouched(tmp_path):
    conn = connect(str(tmp_path / "t.db"))
    raw = make_event("wazuh", "h1", "2026-12-05T12:00:00+0000", {"id": "raw1"})
    save_events(conn, [raw])
    events, groups = sample()
    start_layer1.store_run(conn, "run1", events, groups)
    events[0]["is_noise"] = True                      # a changed result for the same run
    start_layer1.store_run(conn, "run1", events, groups)
    assert count(conn, "normalized") == 3             # replaced, not 6
    assert count(conn, "wazuh") == 1                  # the raw row is still there
    start_layer1.store_run(conn, "run2", events, groups)
    assert count(conn, "normalized") == 6             # a second run lives next to the first
