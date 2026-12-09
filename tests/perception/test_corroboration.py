
import unittest

from verdict.layer1_perception.cross_host import corroborate_candidates


def candidate(
    source,
    target,
    event_id,
    timestamp,
):

    return {
        "observed_on": source,
        "candidate_host": target,
        "status": "unverified",
        "evidence_ids": [event_id],
        "support_count": 1,
        "observations": [{
            "event_id": event_id,
            "timestamp": timestamp,
            "field": "net_dst",
        }],
    }


class CorroborationTests(unittest.TestCase):

    def setUp(self):

        self.first = candidate(
            "host-a",
            "host-b",
            "event-1",
            "2026-01-01T10:00:00Z",
        )

        self.reverse = candidate(
            "host-b",
            "host-a",
            "event-2",
            "2026-01-01T10:00:20Z",
        )

    def test_single_sided(self):

        result = corroborate_candidates(
            [self.first]
        )

        self.assertEqual(
            result[0]["relationship_status"],
            "single_sided_reference"
        )

    def test_reciprocal_reference(self):

        result = corroborate_candidates([
            self.first,
            self.reverse
        ])

        self.assertEqual(
            result[0]["relationship_status"],
            "reciprocal_temporal_reference"
        )

    def test_time_difference(self):

        result = corroborate_candidates([
            self.first,
            self.reverse
        ])

        self.assertEqual(
            result[0]["corroboration"][0]
            ["time_delta_seconds"],
            20
        )

    def test_outside_time_window(self):

        result = corroborate_candidates(
            [self.first, self.reverse],
            max_delta_seconds=10
        )

        self.assertEqual(
            result[0]["relationship_status"],
            "single_sided_reference"
        )

    def test_remains_unverified(self):

        result = corroborate_candidates([
            self.first,
            self.reverse
        ])

        for relationship in result:
            self.assertEqual(
                relationship["status"],
                "unverified"
            )

    def test_evidence_provenance(self):

        result = corroborate_candidates([
            self.first,
            self.reverse
        ])

        proof = result[0]["corroboration"][0]

        self.assertEqual(
            proof["first_event_id"],
            "event-1"
        )

        self.assertEqual(
            proof["second_event_id"],
            "event-2"
        )

    def test_empty_candidates(self):

        self.assertEqual(
            corroborate_candidates([]),
            []
        )

    def test_invalid_tolerance(self):

        with self.assertRaises(ValueError):

            corroborate_candidates(
                [self.first],
                max_delta_seconds=0
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
