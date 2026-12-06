
"""
NOna - Real telemetry targeted retrieval tests.

Read-only testing using Sara's evidence database.
No CALDERA ground truth.
No external LLM calls.
"""

import os

from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.query_tools import extract_field
from verdict.layer1_perception.strict_query_guard import StrictQueryGuard

DB_PATH = (
    os.environ["VERDICT_DB"]
)

store = TargetedEvidenceStore(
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

START = "2026-12-05T12:34:00Z"
END = "2026-12-05T13:34:00Z"

results = []


def run_test(name, tool, host, **extra):

    query = {
        "tool": tool,
        "host": host,
        "start": START,
        "end": END,
        "limit": 200,
    }

    query.update(extra)

    result = store.retrieve(
        guard.check(query)
    )

    print(f"\n=== {name} ===")
    print("Host:", host)
    print("Tool:", tool)
    print("Status:", result["status"])
    print("Matched:", result["matched_count"])
    print("Returned:", result["returned_count"])

    assert result["returned_count"] <= 200

    if result["status"] == "refinement_required":
        assert result["matched_count"] > 200
        assert result["returned_count"] == 0
        assert result["events"] == []

    elif result["status"] == "success":
        assert result["matched_count"] == result["returned_count"]

    elif result["status"] == "no_evidence":
        assert result["matched_count"] == 0
        assert result["events"] == []

    else:
        raise AssertionError("Unexpected status")

    for event in result["events"]:
        assert event["source"] == "wazuh"
        assert event["host"] == host

    assert len({
        e["event_id"] for e in result["events"]
    }) == result["returned_count"]

    results.append((name, result["status"]))

    print("PASS")

    return result


# Test 1: Network retrieval

network = run_test(
    "Network evidence",
    "get_network",
    "ws-01",
)

# Test 2: File creation evidence

files = run_test(
    "File creation evidence",
    "get_file_writes",
    "ws-01",
)

for event in files["events"]:
    assert extract_field(
        event["payload"], "file_target"
    )
    assert "11" in [
        str(v) for v in extract_field(
            event["payload"], "windows_event_id"
        )
    ]

# Test 3: High-severity evidence

severity = run_test(
    "High-severity evidence",
    "get_high_severity",
    "ws-02",
)

for event in severity["events"]:
    levels = extract_field(
        event["payload"], "rule_level"
    )
    assert any(int(v) >= 10 for v in levels)

# Test 4: Domain controller evidence

dc = run_test(
    "Domain controller evidence",
    "get_events",
    "dc-01",
)

# Obtain test values from observed telemetry.

conn = store._connect()

try:

    process_guid = None
    mitre_id = None

    rows = conn.execute("""
        SELECT payload
        FROM raw_events
        WHERE source = ?
          AND host = ?
          AND timestamp BETWEEN ? AND ?
        ORDER BY timestamp, event_id
    """, (
        "wazuh",
        "ws-01",
        "2026-12-05T12:34:00.000000Z",
        "2026-12-05T13:34:00.000000Z",
    ))

    for (payload,) in rows:

        if process_guid is None:
            values = extract_field(
                payload, "process_guid"
            )
            if values:
                process_guid = values[0]

        if mitre_id is None:
            values = extract_field(
                payload, "mitre"
            )
            if values:
                mitre_id = values[0]

        if process_guid and mitre_id:
            break

finally:
    conn.close()


# Test 5: Process relationship evidence

assert process_guid, "No process GUID in test window"

process = run_test(
    "Process relationship evidence",
    "get_process_tree",
    "ws-01",
    process_guid=process_guid,
)

assert process["matched_count"] > 0

for event in process["events"]:
    values = (
        extract_field(event["payload"], "process_guid")
        + extract_field(event["payload"], "parent_guid")
    )
    assert str(process_guid).casefold() in {
        str(v).casefold() for v in values
    }


# Test 6: Technique-tagged evidence

assert mitre_id, "No MITRE tag in test window"

technique = run_test(
    "Technique-tagged evidence",
    "get_by_technique",
    "ws-01",
    mitre_id=mitre_id,
)

assert technique["matched_count"] > 0

for event in technique["events"]:
    values = extract_field(
        event["payload"], "mitre"
    )
    assert mitre_id.casefold() in {
        str(v).casefold() for v in values
    }


print("\n=== FINAL RESULTS ===")

for name, status in results:
    print(f"PASS | {name} | {status}")

print("\nPassed:", len(results), "/ 6")
print("Remaining query budget:", guard.budget)
print("REAL TARGETED RETRIEVAL TEST PASSED")
