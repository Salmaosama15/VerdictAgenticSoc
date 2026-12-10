"""
scripts/start_layer1.py

Puts the NORMALIZED events and the INCIDENT GROUPS of a run into the collector's database
(raw_events table), using the collector's own functions. It does not normalize anything: it reads the
files written by layer1_pipeline_report.py.

USAGE (repo root, venv active):
    python scripts\\start_layer1.py <run folder> [--db verdict.db]
    e.g. python scripts\\start_layer1.py fixtures\\apt29-000-run

Reads:   <run folder>\\derived\\layer1\\events.normalized.json
         <run folder>\\derived\\layer1\\events.groups.json
Writes:  rows in raw_events with source "normalized" (one per event) and "incident_group" (one per group).
         The run name (the folder name) is stored inside each payload as "run".

Running it again for the same run replaces that run's rows. The CALDERA answer key is never loaded.
Do not commit the .db file.
"""
import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from verdict.layer1_perception.collector import connect, make_event, query_events, save_events  # noqa: E402

SOURCE_EVENTS = "normalized"
SOURCE_GROUPS = "incident_group"

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if USE_COLOR and os.name == "nt":
    os.system("")


def blue(text) -> str:
    return f"\033[1m\033[94m{text}\033[0m" if USE_COLOR else str(text)


def load_list(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def store_run(conn, run: str, events: list, groups: list) -> dict:
    """Replace this run's normalized events and groups in raw_events. Returns the counts."""
    with conn:
        conn.execute(
            "DELETE FROM raw_events WHERE source IN (?, ?) AND json_extract(payload, '$.run') = ?",
            (SOURCE_EVENTS, SOURCE_GROUPS, run))

    ev_rows, ev_skipped = [], 0
    for ev in events:
        try:
            ev_rows.append(make_event(SOURCE_EVENTS, ev.get("host") or "unknown", ev.get("ts"), {**ev, "run": run}))
        except (ValueError, TypeError, AttributeError):
            ev_skipped += 1          # event without a usable timestamp

    gr_rows, gr_skipped = [], 0
    for g in groups:
        try:
            host = (g.get("hosts") or ["unknown"])[0]
            gr_rows.append(make_event(SOURCE_GROUPS, host, g.get("start_ts"), {**g, "run": run}))
        except (ValueError, TypeError, AttributeError):
            gr_skipped += 1

    return {"events_read": len(events), "events_new": save_events(conn, ev_rows), "events_skipped": ev_skipped,
            "groups_read": len(groups), "groups_new": save_events(conn, gr_rows), "groups_skipped": gr_skipped}


def main():
    ap = argparse.ArgumentParser(description="Store normalized events and incident groups in the collector DB")
    ap.add_argument("run", help="run folder (needs derived/layer1/events.normalized.json and events.groups.json)")
    ap.add_argument("--db", default="verdict.db", help="database file (default: verdict.db)")
    args = ap.parse_args()

    run_dir = Path(args.run).resolve()
    ev_file = run_dir / "derived" / "layer1" / "events.normalized.json"
    gr_file = run_dir / "derived" / "layer1" / "events.groups.json"
    for f in (ev_file, gr_file):
        if not f.is_file():
            sys.exit(f"missing file: {f}\n(run layer1_pipeline_report.py for this run first)")

    events, groups = load_list(ev_file), load_list(gr_file)
    conn = connect(args.db)
    c = store_run(conn, run_dir.name, events, groups)

    print(f"== {run_dir.name} ==")
    print(blue(f"normalized events: read {c['events_read']}, stored {c['events_new']}, skipped {c['events_skipped']} (no timestamp)"))
    print(blue(f"incident groups  : read {c['groups_read']}, stored {c['groups_new']}, skipped {c['groups_skipped']}"))
    print(f"\nDatabase: {Path(args.db).resolve()}")
    for source, n in conn.execute("SELECT source, COUNT(*) FROM raw_events GROUP BY source ORDER BY source"):
        print(f"  rows with source {source!r}: {n}")

    # prove the collector's own query path finds them: first host, first group's time window
    if groups and groups[0].get("hosts") and groups[0].get("start_ts") and groups[0].get("end_ts"):
        g = groups[0]
        found = query_events(conn, g["hosts"][0], g["start_ts"], g["end_ts"], source=SOURCE_EVENTS)
        print(blue(f"\ncheck: query_events(host={g['hosts'][0]!r}, {g['start_ts'][:19]} .. {g['end_ts'][:19]}, "
                   f"source='normalized') -> {len(found)} events"))
    conn.close()


if __name__ == "__main__":
    main()
