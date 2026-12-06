
import unittest

from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.strict_query_guard import StrictQueryGuard


class StrictGuardTests(unittest.TestCase):

    def setUp(self):

        self.guard = StrictQueryGuard(
            authorized_hosts={"host-a", "host-b"},
            scope_start="2026-01-01T10:00:00Z",
            scope_end="2026-01-01T12:00:00Z",
        )

        self.base = {
            "tool": "get_events",
            "host": "host-a",
            "start": "2026-01-01T10:10:00Z",
            "end": "2026-01-01T10:20:00Z",
            "limit": 100,
        }

    def check(self, **changes):

        query = dict(self.base)
        query.update(changes)

        return self.guard.check(query)

    def test_valid_query(self):
        self.assertEqual(
            self.check()["host"],
            "host-a"
        )

    def test_missing_host(self):
        with self.assertRaises(QueryGuardError):
            self.check(host=None)

    def test_unauthorized_host(self):
        with self.assertRaises(QueryGuardError):
            self.check(host="outside-host")

    def test_missing_time(self):
        with self.assertRaises(QueryGuardError):
            self.check(start=None)

    def test_missing_timezone(self):
        with self.assertRaises(QueryGuardError):
            self.check(
                start="2026-01-01T10:10:00"
            )

    def test_outside_scope(self):
        with self.assertRaises(QueryGuardError):
            self.check(
                start="2026-01-01T09:00:00Z"
            )

    def test_boolean_limit(self):
        with self.assertRaises(QueryGuardError):
            self.check(limit=True)

    def test_nested_filter(self):
        with self.assertRaises(QueryGuardError):
            self.check(
                filters={"image": {"value": "test"}}
            )

    def test_unauthorized_source(self):
        with self.assertRaises(QueryGuardError):
            self.check(source="caldera")

    def test_unknown_tool(self):
        with self.assertRaises(QueryGuardError):
            self.check(tool="execute_command")

    def test_duplicate_limit_change(self):

        self.check(limit=100)

        with self.assertRaises(QueryGuardError):
            self.check(limit=200)

    def test_duplicate_host_case(self):

        self.check(host="host-a")

        with self.assertRaises(QueryGuardError):
            self.check(host="HOST-A")

    def test_duplicate_timezone(self):

        self.check()

        with self.assertRaises(QueryGuardError):
            self.check(
                start="2026-01-01T12:10:00+02:00",
                end="2026-01-01T12:20:00+02:00",
            )

    def test_duplicate_filter_order(self):

        self.check(
            filters={"image": ["a.exe", "b.exe"]}
        )

        with self.assertRaises(QueryGuardError):
            self.check(
                filters={"image": ["B.EXE", "A.EXE"]}
            )

    def test_attempt_budget(self):

        self.guard.attempts_left = 2

        for _ in range(2):
            with self.assertRaises(QueryGuardError):
                self.check(host="outside-host")

        self.assertEqual(
            self.guard.attempts_left, 0
        )

        with self.assertRaises(QueryGuardError):
            self.check()

    def test_query_budget(self):

        self.guard.budget = 1

        self.check()

        with self.assertRaises(QueryGuardError):
            self.check(host="host-b")

    def test_new_generic_fields(self):

        result = self.check(
            filters={"windows_event_id": "4624"}
        )

        self.assertIn(
            "windows_event_id",
            result["filters"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

