
"""
NOna - Targeted retrieval tests.
Synthetic SQLite evidence fixture.
"""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.strict_query_guard import StrictQueryGuard


class TargetedStoreTests(unittest.TestCase):

    def setUp(self):

        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "evidence.db"

        conn = sqlite3.connect(self.db)

        conn.execute("""
            CREATE TABLE raw_events (
                event_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                host TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload TEXT NOT NULL
            )
        """)

        process = {
            "data": {
                "win": {
                    "system": {
                        "eventID": "1",
                        "providerName":
                            "Microsoft-Windows-Sysmon"
                    },
                    "eventdata": {
                        "image": "example.exe",
                        "processGuid": "{PROCESS-1}"
                    }
                }
            },
            "rule": {
                "level": 12,
                "mitre": {"id": ["T1059"]}
            }
        }

        network = {
            "data": {
                "event_type": "flow",
                "src_ip": "192.0.2.10",
                "dest_ip": "192.0.2.20"
            }
        }

        file_event = {
            "data": {
                "win": {
                    "system": {
                        "eventID": "11",
                        "providerName":
                            "Microsoft-Windows-Sysmon"
                    },
                    "eventdata": {
                        "targetFilename":
                            "C:\\Lab\\example.txt"
                    }
                }
            }
        }

        records = [
            ("e1", "wazuh", "ws-01", process),
            ("e2", "wazuh", "ws-01", network),
            ("e3", "wazuh", "ws-01", file_event),
            ("e4", "wazuh_alert", "ws-01", process),
            ("e5", "caldera", "ws-01", process),
            ("e6", "wazuh", "outside-host", process),
        ]

        for eid, source, host, payload in records:
            conn.execute(
                "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
                (
                    eid,
                    source,
                    host,
                    "2026-12-05T13:00:00.000000Z",
                    json.dumps(payload),
                )
            )

        conn.commit()
        conn.close()

        self.store = TargetedEvidenceStore(
            self.db,
            authorized_hosts={"ws-01"},
            scope_start="2026-12-05T12:00:00Z",
            scope_end="2026-12-05T14:00:00Z",
        )

        self.guard = StrictQueryGuard(
            authorized_hosts=self.store.authorized_hosts,
            scope_start=self.store.scope_start,
            scope_end=self.store.scope_end,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def query(self, tool="get_events", **extra):

        q = {
            "tool": tool,
            "host": "ws-01",
            "start": "2026-12-05T13:00:00Z",
            "end": "2026-12-05T13:01:00Z",
            "limit": 200,
        }

        q.update(extra)

        return self.store.retrieve(
            self.guard.check(q)
        )

    def test_general(self):
        result = self.query()
        self.assertEqual(result["returned_count"], 3)

    def test_image_filter(self):
        result = self.query(
            filters={"image": "example.exe"}
        )
        self.assertEqual(result["returned_count"], 1)

    def test_network(self):
        result = self.query("get_network")
        self.assertEqual(result["returned_count"], 1)

    def test_file_creation(self):
        result = self.query("get_file_writes")
        self.assertEqual(result["returned_count"], 1)

    def test_process_relationship(self):
        result = self.query(
            "get_process_tree",
            process_guid="{PROCESS-1}"
        )
        self.assertEqual(result["returned_count"], 1)

    def test_high_severity(self):
        result = self.query("get_high_severity")
        self.assertEqual(result["returned_count"], 1)

    def test_mitre(self):
        result = self.query(
            "get_by_technique",
            mitre_id="T1059"
        )
        self.assertEqual(result["returned_count"], 1)

    def test_count_first(self):
        result = self.query(limit=1)

        self.assertEqual(
            result["status"],
            "refinement_required"
        )

        self.assertEqual(result["matched_count"], 3)
        self.assertEqual(result["returned_count"], 0)

    def test_filtered_count_first(self):
        result = self.query(
            filters={"image": "example.exe"},
            limit=1
        )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["matched_count"], 1)

    def test_no_evidence(self):
        result = self.query(
            filters={"image": "missing.exe"}
        )
        self.assertEqual(result["status"], "no_evidence")

    def test_ground_truth_excluded(self):
        result = self.query()

        ids = {
            e["event_id"]
            for e in result["events"]
        }

        self.assertEqual(ids, {"e1", "e2", "e3"})

    def test_unauthorized_host(self):
        with self.assertRaises(QueryGuardError):
            self.query(host="outside-host")

    def test_nested_filter_rejected(self):
        with self.assertRaises(QueryGuardError):
            self.query(
                filters={"image": {"value": "example.exe"}}
            )

    def test_missing_process_guid(self):
        with self.assertRaises(QueryGuardError):
            self.query("get_process_tree")

    def test_missing_mitre_id(self):
        with self.assertRaises(QueryGuardError):
            self.query("get_by_technique")


if __name__ == "__main__":
    unittest.main(verbosity=2)
