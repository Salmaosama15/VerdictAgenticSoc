"""Layer 1 (Perception): collect, store and query raw JSON events."""
import hashlib
import json
import re
import sqlite3
from dataclasses import astuple, dataclass
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_events (
    event_id  TEXT PRIMARY KEY,
    source    TEXT NOT NULL,
    host      TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    payload   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_raw_host_time ON raw_events(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_raw_time ON raw_events(timestamp);
"""


@dataclass(frozen=True)
class RawEvent:
    event_id: str   # hash of source + JSON content
    source: str     # "wazuh" or "caldera"
    host: str       # lowercase host name
    timestamp: str  # UTC, fixed width, so text order = time order
    payload: str    # original JSON text


def to_utc(value: str) -> str:
    """'2026-11-20T12:15:30.123+0200' -> '2026-11-20T10:15:30.123000Z'"""
    text = value.strip().replace("Z", "+00:00")
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp has no timezone: {value}")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def make_event(source: str, host: str, timestamp: str, obj: dict, payload: str = None) -> RawEvent:
    if not host or not timestamp:
        raise ValueError("missing host or timestamp")
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    event_id = hashlib.sha256(f"{source}|{canonical}".encode()).hexdigest()
    if payload is None:
        payload = json.dumps(obj, ensure_ascii=False)
    return RawEvent(event_id, source, host.strip().lower(), to_utc(timestamp), payload)


def connect(path: str = "verdict.db") -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn


def save_events(conn: sqlite3.Connection, events) -> int:
    """Insert events, ignoring duplicates. Returns the number of new rows."""
    before = conn.total_changes
    with conn:  # one transaction: all or nothing
        conn.executemany(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(event_id) DO NOTHING",
            [astuple(e) for e in events],
        )
    return conn.total_changes - before


def _read_json(path: str):
    """Yield (object, original_text) from a JSON or JSON-lines file."""
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        for line in text.split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line), line
            except json.JSONDecodeError:
                yield None, line
        return
    for item in doc if isinstance(doc, list) else [doc]:
        yield item, None


def ingest_wazuh(conn: sqlite3.Connection, path: str, source: str = "wazuh") -> dict:
    """Wazuh alerts.json / archives.json, including Sysmon and Suricata events."""
    events, skipped = [], 0
    for obj, line in _read_json(path):
        try:
            if "_source" in obj:  # indexer export wrapper
                alert, line = obj["_source"], None
            else:
                alert = obj
            host = (alert.get("agent", {}).get("name")
                    or alert.get("data", {}).get("win", {}).get("system", {}).get("computer"))
            ts = alert.get("timestamp") or alert.get("@timestamp")
            # keep the full object (with the wrapper) as payload
            payload = line if line else json.dumps(obj, ensure_ascii=False)
            events.append(make_event(source, host, ts, alert, payload))
        except (ValueError, TypeError, AttributeError):
            skipped += 1
    new = save_events(conn, events)
    return {"read": len(events) + skipped, "new": new,
            "duplicates": len(events) - new, "skipped": skipped}


def _caldera_records(doc):
    """Yield (host, timestamp, record) from an operation report or event log."""
    if isinstance(doc, dict) and isinstance(doc.get("steps"), dict):  # report
        hosts = {a.get("paw"): a.get("host") for a in doc.get("host_group", [])}
        for paw, group in doc["steps"].items():
            for step in group.get("steps", []):
                record = {**step, "paw": paw, "operation": doc.get("name")}
                yield hosts.get(paw), step.get("run") or step.get("delegated"), record
    else:  # event log entry
        meta = doc.get("agent_metadata", {})
        ts = doc.get("delegated_timestamp") or doc.get("collected_timestamp")
        yield meta.get("host"), ts, doc


def ingest_caldera(conn: sqlite3.Connection, path: str) -> dict:
    events, skipped = [], 0
    for obj, _ in _read_json(path):
        try:
            for host, ts, record in _caldera_records(obj):
                try:
                    events.append(make_event("caldera", host, ts, record))
                except (ValueError, TypeError, AttributeError):
                    skipped += 1
        except (ValueError, TypeError, AttributeError):
            skipped += 1
    new = save_events(conn, events)
    return {"read": len(events) + skipped, "new": new,
            "duplicates": len(events) - new, "skipped": skipped}


def query_events(conn, host: str, start_time: str, end_time: str, source: str = None):
    """Events for one host with start_time <= timestamp <= end_time."""
    sql = ("SELECT event_id, source, host, timestamp, payload FROM raw_events "
           "WHERE host = ? AND timestamp BETWEEN ? AND ?")
    args = [host.strip().lower(), to_utc(start_time), to_utc(end_time)]
    if source is not None:
        sql += " AND source = ?"
        args.append(source)
    sql += " ORDER BY timestamp, event_id"
    return [RawEvent(*row) for row in conn.execute(sql, args)]


def query_evidence(conn, host: str, start_time: str, end_time: str):
    """For Step 4 / the LLM: telemetry only, never CALDERA ground truth."""
    return query_events(conn, host, start_time, end_time, source="wazuh")
