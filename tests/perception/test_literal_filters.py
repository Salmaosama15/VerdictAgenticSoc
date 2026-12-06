
"""Regression tests for literal telemetry filters."""

import json
import sqlite3

import pytest

from verdict.layer1_perception.evidence_store import (
    TargetedEvidenceStore,
)
from verdict.layer1_perception.strict_query_guard import (
    StrictQueryGuard,
)


VALUES = [
    "or",
    "$env:TEMP",
    "--version",
    r"..\folder",
    r"C:\xampp",
]

HOSTS = {"host-a"}

START = "2026-01-01T10:00:00Z"
END = "2026-01-01T12:00:00Z"


@pytest.fixture
def store(tmp_path):

    db = tmp_path / "literal_filters.db"

    conn = sqlite3.connect(db)

    try:
        conn.execute("""
            CREATE TABLE raw_events (
                event_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                host TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload TEXT NOT NULL
            )
        """)

        for index, value in enumerate(VALUES):

            payload = {
                "data": {
                    "win": {
                        "eventdata": {
                            "commandLine": value
                        }
                    }
                }
            }

            conn.execute(
                "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
                (
                    f"event-{index}",
                    "wazuh",
                    "host-a",
                    "2026-01-01T10:00:01.000000Z",
                    json.dumps(payload),
                ),
            )

        conn.commit()

    finally:
        conn.close()

    return TargetedEvidenceStore(
        db_path=db,
        authorized_hosts=HOSTS,
        scope_start=START,
        scope_end=END,
    )


@pytest.mark.parametrize("value", VALUES)
def test_literal_filter_retrieval(store, value):

    guard = StrictQueryGuard(
        authorized_hosts=HOSTS,
        scope_start=START,
        scope_end=END,
    )

    query = {
        "tool": "get_events",
        "host": "host-a",
        "start": START,
        "end": END,
        "limit": 200,
        "filters": {
            "command_line": value,
        },
    }

    approved = guard.check(query)

    result = store.retrieve(approved)

    assert result["status"] == "success"
    assert result["matched_count"] == 1
    assert result["returned_count"] == 1

    expected_id = f"event-{VALUES.index(value)}"

    assert result["events"][0]["event_id"] == expected_id

