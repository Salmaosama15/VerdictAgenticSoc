
"""
VERDICT Task #6 - NOna.

Shared stateless query validation and stateful
investigation budget enforcement.
"""

import hashlib
import json
from datetime import UTC, datetime

from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.query_tools import FIELD_PATHS


MAX_ROWS = 200
MAX_WINDOW_SECONDS = 7200
MAX_FILTERS = 10
MAX_FILTER_VALUES = 20
MAX_VALUE_LENGTH = 1024


SUPPORTED_TOOLS = frozenset({
    "get_events",
    "get_process_tree",
    "get_file_writes",
    "get_network",
    "get_high_severity",
    "get_by_technique",
})


ALLOWED_KEYS = frozenset({
    "tool",
    "host",
    "start",
    "end",
    "source",
    "filters",
    "limit",
    "process_guid",
    "mitre_id",
})


SPECIAL_PARAMETERS = {
    "get_process_tree": "process_guid",
    "get_by_technique": "mitre_id",
}


def normalize_time(value):
    """Convert timezone-aware timestamps to UTC."""

    if not isinstance(value, str):
        raise QueryGuardError("Timestamp required")

    try:
        dt = datetime.fromisoformat(value)

        if dt.tzinfo is None:
            raise QueryGuardError("Timezone required")

        return dt.astimezone(UTC).isoformat(
            timespec="microseconds"
        ).replace("+00:00", "Z")

    except (ValueError, OverflowError) as exc:
        raise QueryGuardError(
            "Invalid timestamp"
        ) from exc


def validate_scoped_query(
    query,
    authorized_hosts,
    scope_start,
    scope_end,
):
    """
    Shared stateless validation.

    Evidence values are treated as literal data.
    No keyword blacklist or executable SQL is allowed.

    This function does not consume query budgets.
    """

    if not isinstance(query, dict):
        raise QueryGuardError(
            "Query must be an object"
        )

    if set(query) - ALLOWED_KEYS:
        raise QueryGuardError(
            "Unexpected query parameter"
        )

    tool = query.get("tool")

    if (
        not isinstance(tool, str)
        or tool not in SUPPORTED_TOOLS
    ):
        raise QueryGuardError("Unsupported tool")

    hosts = {
        h.strip().lower()
        for h in authorized_hosts
    }

    host = query.get("host")

    if not isinstance(host, str):
        raise QueryGuardError("Host required")

    host = host.strip().lower()

    if host not in hosts:
        raise QueryGuardError("Unauthorized host")

    start = normalize_time(query.get("start"))
    end = normalize_time(query.get("end"))

    scope_start = normalize_time(scope_start)
    scope_end = normalize_time(scope_end)

    if scope_end <= scope_start:
        raise QueryGuardError(
            "Invalid investigation scope"
        )

    if end <= start:
        raise QueryGuardError(
            "Invalid time window"
        )

    if start < scope_start or end > scope_end:
        raise QueryGuardError(
            "Outside investigation scope"
        )

    duration = (
        datetime.fromisoformat(end)
        - datetime.fromisoformat(start)
    ).total_seconds()

    if duration > MAX_WINDOW_SECONDS:
        raise QueryGuardError(
            "Query exceeds maximum time window"
        )

    source = query.get("source")

    if source not in (None, "wazuh"):
        raise QueryGuardError(
            "Unauthorized source"
        )

    limit = query.get("limit", MAX_ROWS)

    if type(limit) is not int or limit < 1:
        raise QueryGuardError("Invalid row limit")

    filters = query.get("filters", {})

    if not isinstance(filters, dict):
        raise QueryGuardError("Invalid filters")

    if len(filters) > MAX_FILTERS:
        raise QueryGuardError("Too many filters")

    normalized_filters = {}

    for field, value in filters.items():

        if field not in FIELD_PATHS:
            raise QueryGuardError(
                "Unsupported filter field"
            )

        values = (
            value if isinstance(value, list)
            else [value]
        )

        if not values or len(values) > MAX_FILTER_VALUES:
            raise QueryGuardError(
                "Invalid filter size"
            )

        normalized_values = []

        for item in values:

            if type(item) not in (str, int):
                raise QueryGuardError(
                    "Invalid filter type"
                )

            item = str(item).casefold()

            if (
                not item.strip()
                or len(item) > MAX_VALUE_LENGTH
            ):
                raise QueryGuardError(
                    "Invalid filter value"
                )

            normalized_values.append(item)

        normalized_filters[field] = sorted(
            set(normalized_values)
        )

    clean = {
        "tool": tool,
        "host": host,
        "start": start,
        "end": end,
        "source": "wazuh",
        "limit": min(limit, MAX_ROWS),
        "filters": normalized_filters,
    }

    required = SPECIAL_PARAMETERS.get(tool)

    for parameter in ("process_guid", "mitre_id"):

        if parameter in query and parameter != required:
            raise QueryGuardError(
                "Unexpected specialized parameter"
            )

    if required:

        value = query.get(required)

        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 128
        ):
            raise QueryGuardError(
                "Missing or invalid tool parameter"
            )

        clean[required] = value.casefold()

    return clean


class StrictQueryGuard:
    """
    Stateful investigation controls.

    Uses the shared validator for query correctness
    and separately enforces investigation budgets.
    """

    def __init__(
        self,
        authorized_hosts,
        scope_start,
        scope_end,
        query_budget=20,
        attempt_budget=30,
    ):

        self.authorized_hosts = {
            h.strip().lower()
            for h in authorized_hosts
        }

        self.scope_start = normalize_time(scope_start)
        self.scope_end = normalize_time(scope_end)

        if self.scope_end <= self.scope_start:
            raise ValueError("Invalid scope")

        if not self.authorized_hosts:
            raise ValueError("No authorized hosts")

        if type(query_budget) is not int or query_budget < 1:
            raise ValueError("Invalid query budget")

        if type(attempt_budget) is not int or attempt_budget < 1:
            raise ValueError("Invalid attempt budget")

        self.budget = query_budget
        self.attempts_left = attempt_budget

        self.seen = set()
        self.trail = []

    def check(self, query):

        if self.attempts_left <= 0:
            raise QueryGuardError(
                "Attempt budget exhausted"
            )

        self.attempts_left -= 1

        try:

            if self.budget <= 0:
                raise QueryGuardError(
                    "Query budget exhausted"
                )

            clean = validate_scoped_query(
                query,
                self.authorized_hosts,
                self.scope_start,
                self.scope_end,
            )

            fingerprint = dict(clean)
            fingerprint.pop("limit", None)

            signature = hashlib.sha256(
                json.dumps(
                    fingerprint,
                    sort_keys=True,
                ).encode()
            ).hexdigest()

            if signature in self.seen:
                raise QueryGuardError(
                    "Repeated evidence query"
                )

            self.seen.add(signature)
            self.budget -= 1

            self.trail.append({
                "status": "approved",
                "signature": signature,
                "budget_left": self.budget,
                "attempts_left": self.attempts_left,
            })

            return clean

        except QueryGuardError:

            self.trail.append({
                "status": "rejected",
                "budget_left": self.budget,
                "attempts_left": self.attempts_left,
            })

            raise
