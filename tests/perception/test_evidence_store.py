
"""Portable unit tests for NOna's evidence store."""

import sqlite3

import pytest

from verdict.layer1_perception.evidence_store import EvidenceStore
from verdict.layer1_perception.query_guard import QueryGuardError


@pytest.fixture
def store(tmp_path):

    db = tmp_path / "synthetic_evidence.db"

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

        rows = [
            (
                "e1", "wazuh", "host-a",
                "2026-01-01T10:00:01.000000Z", "{}"
            ),
            (
                "e2", "wazuh", "host-a",
                "2026-01-01T10:00:02.000000Z", "{}"
            ),
            (
                "e3", "wazuh", "host-a",
                "2026-01-01T10:00:03.000000Z", "{}"
            ),
            (
                "e4", "wazuh", "host-b",
                "2026-01-01T10:00:04.000000Z", "{}"
            ),
            (
                "e5", "wazuh_alert", "host-a",
                "2026-01-01T10:00:01.000000Z", "{}"
            ),
            (
                "e6", "caldera", "host-a",
                "2026-01-01T10:00:01.000000Z", "{}"
            ),
        ]

        conn.executemany(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
            rows,
        )

        conn.commit()

    finally:
        conn.close()

    return EvidenceStore(
        db_path=db,
        authorized_hosts={"host-a", "host-b"},
        scope_start="2026-01-01T10:00:00Z",
        scope_end="2026-01-01T12:00:00Z",
    )


def make_query(**changes):

    query = {
        "tool": "get_events",
        "host": "host-a",
        "start": "2026-01-01T10:00:00Z",
        "end": "2026-01-01T10:01:00Z",
        "limit": 200,
    }

    query.update(changes)

    return query


def test_broad_query(store):

    result = store.retrieve(
        make_query(limit=2)
    )

    assert result["status"] == "refinement_required"
    assert result["matched_count"] == 3
    assert result["returned_count"] == 0
    assert result["events"] == []


def test_narrow_query(store):

    result = store.retrieve(
        make_query(
            end="2026-01-01T10:00:01Z"
        )
    )

    assert result["status"] == "success"
    assert result["returned_count"] == 1
    assert result["events"][0]["event_id"] == "e1"
    assert result["events"][0]["source"] == "wazuh"


def test_other_authorized_host(store):

    result = store.retrieve(
        make_query(host="host-b")
    )

    assert result["status"] == "success"
    assert result["returned_count"] == 1
    assert result["events"][0]["host"] == "host-b"


def test_unauthorized_host(store):

    with pytest.raises(QueryGuardError):
        store.retrieve(
            make_query(host="outside-host")
        )


def test_missing_time_window(store):

    query = make_query()

    del query["start"]
    del query["end"]

    with pytest.raises(QueryGuardError):
        store.retrieve(query)

