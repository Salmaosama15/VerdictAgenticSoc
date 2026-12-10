
import os
import sqlite3
from collections import Counter
from pathlib import Path

from verdict.layer1_perception.query_tools import (
    FIELD_PATHS,
    extract_evidence_fields,
)

DB_PATH = Path(
    os.environ["VERDICT_DB"]
)

conn = sqlite3.connect(
    DB_PATH.as_uri() + "?mode=ro",
    uri=True,
)

conn.execute("PRAGMA query_only = ON")

try:
    hosts = conn.execute("""
        SELECT DISTINCT host
        FROM raw_events
        WHERE source = 'wazuh'
        ORDER BY host
    """).fetchall()

    total_errors = 0

    for (host,) in hosts:

        counts = Counter()
        total = 0
        errors = 0

        rows = conn.execute("""
            SELECT payload
            FROM raw_events
            WHERE source = ?
            AND host = ?
        """, ("wazuh", host))

        for (payload,) in rows:

            total += 1

            try:
                fields = extract_evidence_fields(payload)
                counts.update(fields.keys())

            except (ValueError, TypeError):
                errors += 1

        total_errors += errors

        print(f"\n=== {host} ===")
        print("Events inspected:", total)
        print("Parsing errors:", errors)

        for field in FIELD_PATHS:
            print(f"{field:22} {counts[field]}")

    print("\nTotal parsing errors:", total_errors)

    assert total_errors == 0

    print("REAL TELEMETRY FIELD TEST PASSED")

finally:
    conn.close()
