
"""
NOna - Real cross-host integration smoke test.

Read-only candidate discovery.
No attack labels used for investigation decisions.
No external LLM or ground-truth access.
"""

import os
import sqlite3
from pathlib import Path

from verdict.layer1_perception.cross_host import (
    HostInventory,
    discover_candidates,
)
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.strict_query_guard import StrictQueryGuard

DB = Path(
    os.environ["VERDICT_DB"]
)

# Test fixture configuration only.
HOSTS = {"ws-01", "ws-02", "dc-01"}

SCOPE_START = "2026-12-05T12:31:54Z"
SCOPE_END = "2026-12-05T15:17:23Z"


inventory = HostInventory(HOSTS)

# Build the test inventory from monitoring metadata.

conn = sqlite3.connect(
    DB.as_uri() + "?mode=ro",
    uri=True,
)

try:
    for host, address in conn.execute("""
        SELECT DISTINCT host,
            json_extract(payload, '$.agent.ip')
        FROM raw_events
        WHERE source = 'wazuh'
    """):
        inventory.register(host, address)

finally:
    conn.close()


store = TargetedEvidenceStore(
    db_path=DB,
    authorized_hosts=HOSTS,
    scope_start=SCOPE_START,
    scope_end=SCOPE_END,
)

guard = StrictQueryGuard(
    authorized_hosts=HOSTS,
    scope_start=SCOPE_START,
    scope_end=SCOPE_END,
)


# Small, bounded development test windows.

windows = [
    ("2026-12-05T13:00:00Z",
     "2026-12-05T13:00:30Z"),

    ("2026-12-05T13:10:00Z",
     "2026-12-05T13:10:30Z"),

    ("2026-12-05T13:20:00Z",
     "2026-12-05T13:20:30Z"),
]

evidence = {}

for host in sorted(HOSTS):

    for start, end in windows:

        query = {
            "tool": "get_events",
            "host": host,
            "start": start,
            "end": end,
            "limit": 200,
        }

        approved = guard.check(query)
        result = store.retrieve(approved)

        print(
            host,
            start,
            "|", result["status"],
            "| matched:", result["matched_count"],
            "| returned:", result["returned_count"],
        )

        assert result["returned_count"] <= 200

        for event in result["events"]:
            assert event["source"] == "wazuh"
            evidence[event["event_id"]] = event


candidates = discover_candidates(
    list(evidence.values()),
    inventory,
)

print("\n=== CROSS-HOST CANDIDATES ===")

for candidate in candidates:

    assert candidate["observed_on"] in HOSTS
    assert candidate["candidate_host"] in HOSTS

    assert (
        candidate["observed_on"]
        != candidate["candidate_host"]
    )

    assert candidate["status"] == "unverified"

    assert set(candidate["evidence_ids"]).issubset(
        evidence.keys()
    )

    print(
        candidate["observed_on"],
        "->",
        candidate["candidate_host"],
        "| supporting records:",
        candidate["support_count"],
        "| status:",
        candidate["status"],
    )


print("\n=== SUMMARY ===")
print("Unique evidence retrieved:", len(evidence))
print("Candidate relationships:", len(candidates))
print("Remaining query budget:", guard.budget)
print("Remaining attempts:", guard.attempts_left)

if not candidates:
    print(
        "No candidate relationships observed "
        "in the selected test windows."
    )

print("CROSS-HOST INTEGRATION SMOKE TEST PASSED")
