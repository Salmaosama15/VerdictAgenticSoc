"""
scripts/check_db.py

Prints what is inside the database written by start_layer1.py: rows per run and source, noise
versus kept events, and a few sample rows. Read-only.

USAGE:  python scripts\\check_db.py [verdict.db]
"""
import os
import sqlite3
import sys

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if USE_COLOR and os.name == "nt":
    os.system("")


def blue(text) -> str:
    return f"\033[1m\033[94m{text}\033[0m" if USE_COLOR else str(text)


db = sys.argv[1] if len(sys.argv) > 1 else "verdict.db"
if not os.path.isfile(db):
    sys.exit(f"missing file: {db}")
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)

print(blue("Rows per source (whole table):"))
for source, n in con.execute("SELECT source, COUNT(*) FROM raw_events GROUP BY source ORDER BY source"):
    print(f"  {source:<16} {n}")

print(blue("\nLayer 1 rows per run:"))
rows = con.execute(
    "SELECT json_extract(payload,'$.run') AS run, source, COUNT(*) FROM raw_events "
    "WHERE source IN ('normalized','incident_group') GROUP BY run, source ORDER BY run, source").fetchall()
for run, source, n in rows:
    print(f"  {run:<18} {source:<15} {n}")

print(blue("\nNoise versus kept (normalized events):"))
for run, noise, n in con.execute(
        "SELECT json_extract(payload,'$.run'), json_extract(payload,'$.is_noise'), COUNT(*) FROM raw_events "
        "WHERE source='normalized' GROUP BY 1, 2 ORDER BY 1, 2"):
    print(f"  {run:<18} {'noise' if noise else 'kept':<6} {n}")

print(blue("\n5 sample normalized events:"))
for r in con.execute(
        "SELECT timestamp, host, json_extract(payload,'$.event_kind'), json_extract(payload,'$.process_name'), "
        "json_extract(payload,'$.is_noise') FROM raw_events WHERE source='normalized' ORDER BY timestamp LIMIT 5"):
    print("  ", r)

print(blue("\n3 sample incident groups:"))
for r in con.execute(
        "SELECT timestamp, host, json_extract(payload,'$.group_reason'), json_array_length(payload,'$.event_ids') "
        "FROM raw_events WHERE source='incident_group' ORDER BY timestamp LIMIT 3"):
    print("  ", r)
con.close()
