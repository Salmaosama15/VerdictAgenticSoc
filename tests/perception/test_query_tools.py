
import json
import unittest

from verdict.layer1_perception.query_tools import (
    extract_evidence_fields,
    extract_field,
)


class QueryToolsTest(unittest.TestCase):

    def setUp(self):

        self.windows = {
            "data": {
                "win": {
                    "system": {
                        "eventID": "1",
                        "providerName": "Microsoft-Windows-Sysmon"
                    },
                    "eventdata": {
                        "image": "example.exe",
                        "processGuid": "{PROCESS-1}",
                        "parentProcessGuid": "{PARENT-1}",
                        "user": "test-user"
                    }
                }
            },
            "rule": {
                "id": "100001",
                "level": 10,
                "mitre": {
                    "id": ["T1059", "T1059.001"]
                }
            }
        }

        self.network = {
            "data": {
                "event_type": "flow",
                "src_ip": "192.0.2.10",
                "dest_ip": "192.0.2.20"
            }
        }

        self.auth = {
            "data": {
                "win": {
                    "system": {
                        "eventID": "4624"
                    },
                    "eventdata": {
                        "targetUserName": "test-user",
                        "ipAddress": "192.0.2.10"
                    }
                }
            }
        }

    def test_process_image(self):
        self.assertEqual(
            extract_field(self.windows, "image"),
            ["example.exe"]
        )

    def test_process_guid(self):
        self.assertEqual(
            extract_field(self.windows, "process_guid"),
            ["{PROCESS-1}"]
        )

    def test_parent_guid(self):
        self.assertEqual(
            extract_field(self.windows, "parent_guid"),
            ["{PARENT-1}"]
        )

    def test_network_destination(self):
        self.assertEqual(
            extract_field(self.network, "net_dst"),
            ["192.0.2.20"]
        )

    def test_authentication_user(self):
        self.assertEqual(
            extract_field(self.auth, "user"),
            ["test-user"]
        )

    def test_authentication_address(self):
        self.assertEqual(
            extract_field(self.auth, "net_src"),
            ["192.0.2.10"]
        )

    def test_mitre_list(self):
        self.assertEqual(
            extract_field(self.windows, "mitre"),
            ["T1059", "T1059.001"]
        )

    def test_rule_level(self):
        self.assertEqual(
            extract_field(self.windows, "rule_level"),
            [10]
        )

    def test_missing_field(self):
        self.assertEqual(
            extract_field(self.auth, "file_target"),
            []
        )

    def test_unknown_field(self):
        with self.assertRaises(ValueError):
            extract_field(self.windows, "unknown")

    def test_wrapped_payload(self):
        self.assertEqual(
            extract_field(
                {"_source": self.windows},
                "image"
            ),
            ["example.exe"]
        )

    def test_json_string(self):
        self.assertEqual(
            extract_field(
                json.dumps(self.windows),
                "image"
            ),
            ["example.exe"]
        )

    def test_invalid_payload(self):
        with self.assertRaises(ValueError):
            extract_field([], "image")

    def test_extract_all_fields(self):
        fields = extract_evidence_fields(self.windows)

        self.assertIn("image", fields)
        self.assertIn("process_guid", fields)
        self.assertIn("mitre", fields)
        self.assertNotIn("net_dst", fields)


if __name__ == "__main__":
    unittest.main(verbosity=2)
