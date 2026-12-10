"""
verdict/layer1_perception/store.py

Saves the Layer 1 results of one run into SQLite: every normalized event (with is_noise and
noise_reason), every incident group, and which event belongs to which group.

Tables (all keyed by `run`, so several runs can live in one database file):
  layer1_runs        one row per run: counts and when it was stored
  normalized_events  one row per event (all NormalizedEvent fields + group_id)
  incident_groups    one row per IncidentGroup
  group_events       group_id <-> event_id membership

Storing a run again replaces that run's rows (it never duplicates them). Other tables in the same
file (for example the raw_events table of the collector) are not touched.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Iterable, List

EVENT_COLUMNS = [
    ("event_id", "TEXT"), ("ts", "TEXT"), ("host", "TEXT"), ("source_type", "TEXT"), ("event_kind", "TEXT"),
    ("process_name", "TEXT"), ("process_id", "INTEGER"), ("parent_process_name", "TEXT"),
    ("parent_process_id", "INTEGER"), ("command_line", "TEXT"), ("user", "TEXT"),
    ("src_ip", "TEXT"), ("src_port", "INTEGER"), ("dest_ip", "TEXT"), ("dest_port", "INTEGER"),
    ("protocol", "TEXT"), ("rule_id", "TEXT"), ("rule_description", "TEXT"), ("rule_level", "INTEGER"),
    ("mitre_ids", "TEXT"),            # JSON list
    ("is_noise", "INTEGER"),          # 0 / 1
    ("noise_reason", "TEXT"), ("raw_ref", "TEXT"), ("target_process_name", "TEXT"),
    ("provider", "TEXT"), ("event_code", "TEXT"), ("signature", "TEXT"), ("signature_id", "TEXT"),
    ("signature_category", "TEXT"), ("dns_query", "TEXT"), ("tls_sni", "TEXT"), ("http_host", "TEXT"),
    ("canonical_event_id", "TEXT"),   # the collector's permanent SHA-256 id of the RAW event (raw_events.event_id), if known
    ("group_id", "TEXT"),             # NULL for noise events (they are not grouped)
]

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS layer1_runs (
    run TEXT PRIMARY KEY, stored_at TEXT, source_file TEXT,
    event_count INTEGER, noise_count INTEGER, kept_count INTEGER, group_count INTEGER
);
CREATE TABLE IF NOT EXISTS normalized_events (
    run TEXT NOT NULL,
    {", ".join(f'"{c}" {t}' for c, t in EVENT_COLUMNS)},
    PRIMARY KEY (run, event_id)
);
CREATE INDEX IF NOT EXISTS ix_ne_host_ts ON normalized_events (run, host, ts);
CREATE INDEX IF NOT EXISTS ix_ne_noise ON normalized_events (run, is_noise);
CREATE INDEX IF NOT EXISTS ix_ne_group ON normalized_events (run, group_id);
CREATE TABLE IF NOT EXISTS incident_groups (
    run TEXT NOT NULL, group_id TEXT NOT NULL, hosts TEXT, start_ts TEXT, end_ts TEXT,
    event_count INTEGER, group_reason TEXT, users TEXT, ips TEXT, nearby_noise_event_ids TEXT,
    PRIMARY KEY (run, group_id)
);
CREATE TABLE IF NOT EXISTS group_events (
    run TEXT NOT NULL, group_id TEXT NOT NULL, event_id TEXT NOT NULL,
    PRIMARY KEY (run, group_id, event_id)
);
CREATE INDEX IF NOT EXISTS ix_ge_event ON group_events (run, event_id);
"""


# Tables first, then (after any migration of an older table) the indexes.
SCHEMA_INDEXES = "\n".join(l for l in SCHEMA.splitlines() if l.startswith("CREATE INDEX"))
SCHEMA_TABLES = "\n".join(l for l in SCHEMA.splitlines() if not l.startswith("CREATE INDEX"))


def _migrate(con: sqlite3.Connection) -> None:
    """Add any column an older version of this table does not have yet."""
    have = {row[1] for row in con.execute("PRAGMA table_info(normalized_events)")}
    for name, typ in EVENT_COLUMNS:
        if name not in have:
            con.execute(f'ALTER TABLE normalized_events ADD COLUMN "{name}" {typ}')


def save_layer1(db_path, run: str, normalized: Iterable, groups: Iterable, source_file: str = "",
                canonical_ids=None) -> dict:
    """Store one run. `normalized` = list of NormalizedEvent, `groups` = list of IncidentGroup.
    `canonical_ids` (optional) = list, same order as `normalized`, of the collector's permanent
    event ids of the raw events; stored as canonical_event_id so a normalized row can be joined
    to raw_events without touching that table. Returns the counts that were stored."""
    normalized = list(normalized)
    groups = list(groups)
    if canonical_ids is not None:
        canonical_ids = list(canonical_ids)
        if len(canonical_ids) != len(normalized):
            raise ValueError("canonical_ids must have one entry per normalized event")
    group_of = {eid: g.group_id for g in groups for eid in g.event_ids}

    con = sqlite3.connect(str(db_path))
    try:
        con.executescript(SCHEMA_TABLES)
        _migrate(con)
        con.executescript(SCHEMA_INDEXES)
        with con:  # one transaction: all or nothing
            for table in ("normalized_events", "incident_groups", "group_events", "layer1_runs"):
                con.execute(f"DELETE FROM {table} WHERE run = ?", (run,))

            cols = [c for c, _ in EVENT_COLUMNS]
            rows = []
            for i, ev in enumerate(normalized):
                d = ev.to_dict()
                d["canonical_event_id"] = canonical_ids[i] if canonical_ids is not None else None
                d["mitre_ids"] = json.dumps(d.get("mitre_ids") or [])
                d["is_noise"] = 1 if d.get("is_noise") else 0
                d["group_id"] = group_of.get(d["event_id"])
                rows.append([run] + [d.get(c) for c in cols])
            con.executemany(
                f'INSERT INTO normalized_events (run, {", ".join(chr(34)+c+chr(34) for c in cols)}) '
                f'VALUES ({", ".join("?" * (len(cols) + 1))})', rows)

            con.executemany(
                "INSERT INTO incident_groups VALUES (?,?,?,?,?,?,?,?,?,?)",
                [(run, g.group_id, json.dumps(g.hosts), g.start_ts, g.end_ts, len(g.event_ids), g.group_reason,
                  json.dumps(g.shared_entities.get("users", [])), json.dumps(g.shared_entities.get("ips", [])),
                  json.dumps(g.nearby_noise_event_ids)) for g in groups])
            con.executemany(
                "INSERT INTO group_events VALUES (?,?,?)",
                [(run, g.group_id, eid) for g in groups for eid in g.event_ids])

            noise = sum(1 for ev in normalized if ev.is_noise)
            counts = {"events": len(normalized), "noise": noise, "kept": len(normalized) - noise,
                      "groups": len(groups)}
            con.execute("INSERT INTO layer1_runs VALUES (?,?,?,?,?,?,?)",
                        (run, datetime.now(timezone.utc).isoformat(), source_file,
                         counts["events"], counts["noise"], counts["kept"], counts["groups"]))
        return counts
    finally:
        con.close()
