
"""
Local smoke tests for NOna Evidence Store.
Uses Sara's actual APT29 evidence database.
"""

import os

from verdict.layer1_perception.evidence_store import EvidenceStore
from verdict.layer1_perception.strict_query_guard import StrictQueryGuard
from verdict.layer1_perception.query_guard import QueryGuardError

DB_PATH = (
    os.environ["VERDICT_DB"]
)

store = EvidenceStore(
    db_path=DB_PATH,
    authorized_hosts={"ws-01", "ws-02", "dc-01"},
    scope_start="2026-12-05T12:31:54Z",
    scope_end="2026-12-05T15:17:23Z",
)

guard = StrictQueryGuard(
            authorized_hosts=store.authorized_hosts,
            scope_start=store.scope_start,
            scope_end=store.scope_end,
        )

tests = [
    (
        "Broad query",
        {
            "tool": "get_events",
            "host": "ws-01",
            "start": "2026-12-05T12:34:00Z",
            "end": "2026-12-05T13:34:00Z",
            "limit": 200,
        },
    ),
    (
        "Narrow query",
        {
            "tool": "get_events",
            "host": "ws-01",
            "start": "2026-12-05T13:00:00Z",
            "end": "2026-12-05T13:00:10Z",
            "limit": 200,
        },
    ),
    (
        "Different authorized host",
        {
            "tool": "get_events",
            "host": "dc-01",
            "start": "2026-12-05T13:00:00Z",
            "end": "2026-12-05T13:01:00Z",
            "limit": 200,
        },
    ),
]

for name, query in tests:
    print(f"\n=== {name} ===")

    approved = guard.check(query)
    result = store.retrieve(approved)

    print("Status:", result["status"])
    print("Matched:", result["matched_count"])
    print("Returned:", result["returned_count"])

    assert result["returned_count"] <= 200

    if result["matched_count"] > 200:
        assert result["status"] == "refinement_required"
        assert not result["events"]

    for event in result["events"]:
        assert event["source"] == "wazuh"
        assert event["host"] == query["host"]

    print("PASS")


print("\n=== Unauthorized host ===")

try:
    query = {
        "tool": "get_events",
        "host": "unknown-host",
        "start": "2026-12-05T13:00:00Z",
        "end": "2026-12-05T13:01:00Z",
    }

    store.retrieve(guard.check(query))

except QueryGuardError as exc:
    print("PASS:", exc)

else:
    raise AssertionError("Unauthorized host accepted")


print("\n=== Missing time window ===")

try:
    store.retrieve({
        "tool": "get_events",
        "host": "ws-01",
    })

except QueryGuardError as exc:
    print("PASS:", exc)

else:
    raise AssertionError("Unbounded query accepted")


print("\nAll smoke tests passed.")
