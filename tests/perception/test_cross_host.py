
import json
import unittest

from verdict.layer1_perception.cross_host import (
    HostInventory,
    discover_candidates,
    normalize_ip,
)


class CrossHostTests(unittest.TestCase):

    def setUp(self):

        self.inventory = HostInventory(
            {"host-a", "host-b", "host-c"}
        )

        self.inventory.register(
            "host-a", "192.0.2.10"
        )

        self.inventory.register(
            "host-b", "192.0.2.20"
        )

        self.inventory.register(
            "host-c", "192.0.2.30"
        )

    def event(
        self,
        event_id="e1",
        host="host-a",
        src="192.0.2.10",
        dst="192.0.2.20",
        source="wazuh",
    ):

        return {
            "event_id": event_id,
            "source": source,
            "host": host,
            "timestamp":
                "2026-01-01T10:00:00.000000Z",
            "payload": json.dumps({
                "data": {
                    "event_type": "flow",
                    "src_ip": src,
                    "dest_ip": dst,
                }
            }),
        }

    def test_known_host(self):

        self.assertEqual(
            self.inventory.resolve("192.0.2.20"),
            "host-b"
        )

    def test_unknown_address(self):

        self.assertIsNone(
            self.inventory.resolve("192.0.2.99")
        )

    def test_unauthorized_registration(self):

        self.assertFalse(
            self.inventory.register(
                "outside-host",
                "192.0.2.99"
            )
        )

    def test_cross_host_candidate(self):

        result = discover_candidates(
            [self.event()],
            self.inventory
        )

        self.assertEqual(len(result), 1)

        self.assertEqual(
            result[0]["candidate_host"],
            "host-b"
        )

    def test_no_self_correlation(self):

        result = discover_candidates(
            [self.event(dst="192.0.2.10")],
            self.inventory
        )

        self.assertEqual(result, [])

    def test_unknown_host_ignored(self):

        result = discover_candidates(
            [self.event(dst="192.0.2.99")],
            self.inventory
        )

        self.assertEqual(result, [])

    def test_ambiguous_mapping(self):

        self.inventory.register(
            "host-c", "192.0.2.20"
        )

        self.assertIsNone(
            self.inventory.resolve("192.0.2.20")
        )

    def test_ground_truth_excluded(self):

        result = discover_candidates(
            [self.event(source="caldera")],
            self.inventory
        )

        self.assertEqual(result, [])

    def test_alert_copy_excluded(self):

        result = discover_candidates(
            [self.event(source="wazuh_alert")],
            self.inventory
        )

        self.assertEqual(result, [])

    def test_unique_evidence_ids(self):

        result = discover_candidates(
            [self.event(), self.event()],
            self.inventory
        )

        self.assertEqual(
            result[0]["support_count"], 1
        )

    def test_multiple_evidence_records(self):

        result = discover_candidates(
            [
                self.event(event_id="e1"),
                self.event(event_id="e2"),
            ],
            self.inventory
        )

        self.assertEqual(
            result[0]["support_count"], 2
        )

    def test_multiple_candidate_hosts(self):

        result = discover_candidates(
            [
                self.event(event_id="e1"),
                self.event(
                    event_id="e2",
                    dst="192.0.2.30"
                ),
            ],
            self.inventory
        )

        self.assertEqual(
            {r["candidate_host"] for r in result},
            {"host-b", "host-c"}
        )

    def test_unauthorized_observed_host(self):

        result = discover_candidates(
            [self.event(host="outside-host")],
            self.inventory
        )

        self.assertEqual(result, [])

    def test_candidate_not_confirmed(self):

        result = discover_candidates(
            [self.event()],
            self.inventory
        )

        self.assertEqual(
            result[0]["status"],
            "unverified"
        )

    def test_ipv4_mapped_ipv6(self):

        self.assertEqual(
            normalize_ip("::ffff:192.0.2.20"),
            "192.0.2.20"
        )

    def test_invalid_address(self):

        self.assertIsNone(
            normalize_ip("invalid-address")
        )

    def test_loopback_ignored(self):

        self.assertIsNone(
            normalize_ip("127.0.0.1")
        )

    def test_evidence_provenance(self):

        result = discover_candidates(
            [self.event()],
            self.inventory
        )

        self.assertEqual(
            result[0]["evidence_ids"],
            ["e1"]
        )

        self.assertEqual(
            result[0]["observations"][0]["field"],
            "net_dst"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
