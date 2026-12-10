"""
tests/layer1/test_layer1_store.py

Storing a run in SQLite: counts match, group membership is stored, noise events have no group,
and storing the same run twice replaces it instead of duplicating it.
"""
import json
import sqlite3
from datetime import datetime, timedelta, timezone

from verdict.layer1_perception.preprocessor import NormalizedEvent, group_events
from verdict.layer1_perception.store import save_layer1

BASE = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def ev(i, s, **kw):
    d = dict(event_id=str(i), ts=(BASE + timedelta(seconds=s)).isoformat(), host="h1",
             source_type="wazuh_sysmon", event_kind="process_create")
    d.update(kw)
    return NormalizedEvent(**d)


def sample():
    evs = [
        ev("a", 0, process_id=1, process_name="C:\\x\\a.exe", mitre_ids=["T1059"], rule_level=12),
        ev("b", 5, process_id=2, parent_process_id=1, parent_process_name="C:\\x\\a.exe", process_name="cmd.exe"),
        ev("n", 6, process_id=3, process_name="noise.exe", is_noise=True, noise_reason="test: noise"),
    ]
    groups = group_events(evs, [e for e in evs if e.is_noise], mode="entity")
    return evs, groups


def count(db, table, run):
    con = sqlite3.connect(db)
    try:
        return con.execute(f"SELECT COUNT(*) FROM {table} WHERE run=?", (run,)).fetchone()[0]
    finally:
        con.close()


def test_counts_membership_and_noise_have_no_group(tmp_path):
    db = tmp_path / "t.db"
    evs, groups = sample()
    counts = save_layer1(db, "run1", evs, groups, source_file="x")
    assert counts == {"events": 3, "noise": 1, "kept": 2, "groups": len(groups)}
    assert count(db, "normalized_events", "run1") == 3
    assert count(db, "incident_groups", "run1") == len(groups)
    assert count(db, "group_events", "run1") == 2           # the noise event is not in any group
    con = sqlite3.connect(db)
    row = con.execute("SELECT is_noise, noise_reason, group_id FROM normalized_events WHERE event_id='n'").fetchone()
    assert row == (1, "test: noise", None)
    assert con.execute("SELECT group_id FROM normalized_events WHERE event_id='a'").fetchone()[0] is not None
    assert json.loads(con.execute("SELECT mitre_ids FROM normalized_events WHERE event_id='a'").fetchone()[0]) == ["T1059"]
    con.close()


def test_storing_the_same_run_again_replaces_it(tmp_path):
    db = tmp_path / "t.db"
    evs, groups = sample()
    save_layer1(db, "run1", evs, groups)
    save_layer1(db, "run1", evs, groups)
    assert count(db, "normalized_events", "run1") == 3
    assert count(db, "layer1_runs", "run1") == 1


def test_two_runs_live_side_by_side(tmp_path):
    db = tmp_path / "t.db"
    evs, groups = sample()
    save_layer1(db, "run1", evs, groups)
    save_layer1(db, "run2", evs, groups)
    assert count(db, "normalized_events", "run1") == 3 and count(db, "normalized_events", "run2") == 3


def test_canonical_ids_are_stored_and_length_is_checked(tmp_path):
    import pytest
    db = tmp_path / "t.db"
    evs, groups = sample()
    save_layer1(db, "run1", evs, groups, canonical_ids=["c1", "c2", None])
    con = sqlite3.connect(db)
    got = dict(con.execute("SELECT event_id, canonical_event_id FROM normalized_events WHERE run='run1'"))
    con.close()
    assert got == {"a": "c1", "b": "c2", "n": None}
    with pytest.raises(ValueError):
        save_layer1(db, "run1", evs, groups, canonical_ids=["only-one"])


def test_older_table_without_the_new_columns_is_migrated(tmp_path):
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE normalized_events (run TEXT NOT NULL, event_id TEXT, PRIMARY KEY (run, event_id))")
    con.commit()
    con.close()
    evs, groups = sample()
    save_layer1(db, "run1", evs, groups, canonical_ids=["c1", "c2", "c3"])
    assert count(db, "normalized_events", "run1") == 3
