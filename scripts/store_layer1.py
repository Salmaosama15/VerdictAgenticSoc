"""
scripts/store_layer1.py

Runs Layer 1 on one or more run folders and stores the normalized events and the incident
groups in a SQLite database (see verdict/layer1_perception/store.py for the tables).

USAGE (repo root, venv active):
    python scripts\\store_layer1.py fixtures\\apt29-run fixtures\\apt29-000-run [--db layer1.db]

Each run folder must contain sanitized\\events.jsonl. The run name stored in the database is the
folder name. Running it again for the same run replaces that run's rows.
Do not commit the .db file.
"""
import argparse
import os
import sqlite3
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from verdict.layer1_perception.preprocessor import load_jsonl, run_pipeline  # noqa: E402
from verdict.layer1_perception.store import save_layer1  # noqa: E402

try:   # optional: gives each row the collector's permanent id so it can be joined to raw_events
    from verdict.layer1_perception.collector import make_event  # noqa: E402
except ModuleNotFoundError:
    make_event = None


def canonical_ids_for(raw_events):
    """The collector's SHA-256 event id of each raw event (source "wazuh"), None where it cannot be made."""
    ids = []
    for r in raw_events:
        try:
            host = (r.get("agent") or {}).get("name") or \
                   ((((r.get("data") or {}).get("win") or {}).get("system") or {}).get("computer"))
            ids.append(make_event("wazuh", host, r.get("timestamp") or r.get("@timestamp"), r).event_id)
        except (ValueError, TypeError, AttributeError):
            ids.append(None)
    return ids

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if USE_COLOR and os.name == "nt":
    os.system("")


def blue(text) -> str:
    return f"\033[1m\033[94m{text}\033[0m" if USE_COLOR else str(text)


def main():
    ap = argparse.ArgumentParser(description="Store Layer 1 results (normalized events + groups) in SQLite")
    ap.add_argument("runs", nargs="+", help="run folder(s), each with sanitized/events.jsonl")
    ap.add_argument("--db", default="layer1.db", help="database file to write (default: layer1.db)")
    args = ap.parse_args()

    for run_dir in map(Path, args.runs):
        events_file = run_dir / "sanitized" / "events.jsonl"
        if not events_file.is_file():
            sys.exit(f"missing file: {events_file}")
        print(f"\n== {run_dir.name} ==")
        print(f"loading {events_file} ...")
        raw = load_jsonl(events_file)
        normalized, groups = run_pipeline(raw)
        canonical = canonical_ids_for(raw) if make_event else None
        if canonical is None:
            print("note: collector.py not found, canonical_event_id will be empty")
        counts = save_layer1(args.db, run_dir.name, normalized, groups, source_file=str(events_file),
                             canonical_ids=canonical)
        print(blue(f"stored: {counts['events']} events ({counts['noise']} noise, {counts['kept']} kept), "
                   f"{counts['groups']} groups"))

    print(blue(f"\nDatabase: {Path(args.db).resolve()}"))
    con = sqlite3.connect(args.db)
    print("\nCheck (rows per run):")
    for run, ev, ne, gr in con.execute(
            "SELECT r.run, (SELECT COUNT(*) FROM normalized_events e WHERE e.run=r.run), "
            "(SELECT COUNT(*) FROM group_events g WHERE g.run=r.run), "
            "(SELECT COUNT(*) FROM incident_groups i WHERE i.run=r.run) FROM layer1_runs r"):
        print(f"  {run:<20} normalized_events={ev:<7} group_events={ne:<7} incident_groups={gr}")
    con.close()


if __name__ == "__main__":
    main()
