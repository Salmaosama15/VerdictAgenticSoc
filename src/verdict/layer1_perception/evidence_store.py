
"""
VERDICT Task #6 - NOna Evidence Store

Read-only, bounded access to Sara's telemetry database.
No LLM calls, no ground truth, no defensive actions.

Version 0.1: host/time retrieval and count-first.
"""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from verdict.layer1_perception.cross_host import normalize_ip
from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.strict_query_guard import validate_scoped_query


def to_utc(value):
    if not isinstance(value, str):
        raise QueryGuardError("Timestamp must be a string")

    try:
        dt = datetime.fromisoformat(
            value
        )
    except ValueError as exc:
        raise QueryGuardError("Invalid timestamp") from exc

    if dt.tzinfo is None:
        raise QueryGuardError(
            "Timezone-aware timestamp required"
        )

    return dt.astimezone(UTC).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )


class EvidenceStore:

    MAX_ROWS = 200

    def __init__(
        self,
        db_path,
        authorized_hosts,
        scope_start,
        scope_end,
    ):
        self.db_path = Path(db_path).resolve()

        if not self.db_path.is_file():
            raise FileNotFoundError(self.db_path)

        self.authorized_hosts = {
            host.strip().lower()
            for host in authorized_hosts
        }

        self.scope_start = to_utc(scope_start)
        self.scope_end = to_utc(scope_end)

        if self.scope_end <= self.scope_start:
            raise ValueError("Invalid investigation scope")

        if not self.authorized_hosts:
            raise ValueError("No authorized hosts")

    def _connect(self):
        conn = sqlite3.connect(
            self.db_path.as_uri() + "?mode=ro",
            uri=True,
        )

        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")

        return conn

    def _prepare(self, query):
        clean = validate_scoped_query(query, self.authorized_hosts, self.scope_start, self.scope_end)

        # Only implemented tools are accepted.
        if clean["tool"] != "get_events":
            raise QueryGuardError(
                "Tool not implemented in this version"
            )

        # Never silently ignore unsupported filters.
        if clean.get("filters"):
            raise QueryGuardError(
                "Field filters not implemented yet"
            )

        if (
            "mitre_id" in clean
            or "process_guid" in clean
        ):
            raise QueryGuardError(
                "Specialized filters not implemented yet"
            )

        if clean.get("source") not in (None, "wazuh"):
            raise QueryGuardError(
                "Specialized telemetry sources not implemented"
            )

        host = clean.get("host")

        if not isinstance(host, str):
            raise QueryGuardError("Host is required")

        host = host.strip().lower()

        if host not in self.authorized_hosts:
            raise QueryGuardError("Unauthorized host")

        if not clean.get("start") or not clean.get("end"):
            raise QueryGuardError(
                "Start and end timestamps are required"
            )

        start = to_utc(clean["start"])
        end = to_utc(clean["end"])

        if (
            start < self.scope_start
            or end > self.scope_end
            or end <= start
        ):
            raise QueryGuardError(
                "Query outside authorized time scope"
            )

        limit = clean["limit"]

        if type(limit) is not int:
            raise QueryGuardError("Invalid limit")

        limit = min(limit, self.MAX_ROWS)

        where = (
            "FROM raw_events "
            "WHERE source = ? "
            "AND host = ? "
            "AND timestamp BETWEEN ? AND ?"
        )

        params = ("wazuh", host, start, end)

        return where, params, limit

    def retrieve(self, query, *, known_event_ids=()):
        """Count novel matches before returning payloads; IDs are trusted caller state.

        The query contract is unchanged. Exclusions cannot be supplied by the planner.
        matched_count counts novel matches; total_matched_count includes known matches.
        """
        where, params, limit = self._prepare(query)
        if isinstance(known_event_ids, (str, bytes)):
            raise QueryGuardError("Expected a collection of known evidence IDs")
        known = frozenset(known_event_ids)
        if any(not isinstance(item, str) or not item for item in known):
            raise QueryGuardError("Invalid known evidence ID")

        conn = self._connect()

        try:
            # Count and retrieval use the same snapshot.
            conn.execute("BEGIN")
            metadata = {}
            if known:
                # A membership function avoids SQL interpolation and variable limits.
                conn.create_function("is_known_event", 1, known.__contains__, deterministic=True)
                total, excluded = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(is_known_event(event_id)), 0) " + where,
                    params,
                ).fetchone()
                count = total - excluded
                metadata = {"total_matched_count": total, "known_matched_count": excluded}
                where += " AND is_known_event(event_id) = 0"
            else:
                count = conn.execute("SELECT COUNT(*) " + where, params).fetchone()[0]

            if count == 0:
                return {
                    "status": "no_new_evidence" if metadata.get("known_matched_count") else "no_evidence",
                    "matched_count": 0,
                    "returned_count": 0,
                    "events": [],
                    **metadata,
                }

            if count > limit:
                return {
                    "status": "refinement_required",
                    "matched_count": count,
                    "returned_count": 0,
                    "limit": limit,
                    "events": [],
                    **metadata,
                }

            rows = conn.execute(
                "SELECT event_id, source, host, "
                "timestamp, payload "
                + where
                + " ORDER BY timestamp, event_id LIMIT ?",
                (*params, limit),
            ).fetchall()

            events = [dict(row) for row in rows]

            return {
                "status": "success",
                "matched_count": count,
                "returned_count": len(events),
                "events": events,
                **metadata,
            }

        finally:
            conn.close()

# ==================================================
# Menna  v0.2 - Targeted evidence retrieval
# ==================================================

import json

from verdict.layer1_perception.query_tools import FIELD_PATHS, extract_field

SUPPORTED_TOOLS = {
    "get_events",
    "get_process_tree",
    "get_file_writes",
    "get_network",
    "get_high_severity",
    "get_by_technique",
}

HIGH_SEVERITY_THRESHOLD = 10


def field_matches(payload, field, expected):
    actual = extract_field(payload, field)

    expected = (
        expected if isinstance(expected, list)
        else [expected]
    )

    if field in {"net_src", "net_dst"}:
        # Match equivalent IPv4 / IPv4-mapped IPv6 spellings, not arbitrary substrings.
        actual = [normalize_ip(value) or value for value in actual]
        expected = [normalize_ip(value) or value for value in expected]

    return any(
        str(a).casefold() == str(b).casefold()
        for a in actual
        for b in expected
    )


def matches_query(payload, query_json):
    query = json.loads(query_json)
    tool = query["tool"]

    # Tool-specific evidence selection.

    if tool == "get_process_tree":
        guid = query["process_guid"]

        if not (
            field_matches(payload, "process_guid", guid)
            or field_matches(payload, "parent_guid", guid)
        ):
            return 0

    elif tool == "get_file_writes":
        if not extract_field(payload, "file_target"):
            return 0

        if not field_matches(
            payload, "provider",
            "Microsoft-Windows-Sysmon"
        ):
            return 0

        if not field_matches(
            payload, "windows_event_id", "11"
        ):
            return 0

    elif tool == "get_network":
        if not extract_field(payload, "net_dst"):
            return 0

    elif tool == "get_high_severity":
        levels = extract_field(payload, "rule_level")

        valid_levels = []

        for level in levels:
            try:
                valid_levels.append(int(level))
            except (ValueError, TypeError):
                continue

        if not any(
            n >= HIGH_SEVERITY_THRESHOLD
            for n in valid_levels
        ):
            return 0

    elif tool == "get_by_technique" and not field_matches(
        payload, "mitre", query["mitre_id"]
    ):
        return 0

    # All explicit filters must match.
    for field, expected in query.get("filters", {}).items():

        if not field_matches(payload, field, expected):
            return 0

    return 1


class TargetedEvidenceStore(EvidenceStore):

    def _connect(self):
        conn = super()._connect()

        conn.create_function(
            "matches_query",
            2,
            matches_query,
            deterministic=True,
        )

        return conn

    def _prepare(self, query):

        if not isinstance(query, dict):
            raise QueryGuardError(
                "Query must be a dictionary"
            )

        if not isinstance(query.get("tool"), str):
            raise QueryGuardError("Invalid tool")

        if query["tool"] not in SUPPORTED_TOOLS:
            raise QueryGuardError(
                "Unsupported retrieval tool"
            )

        filters = query.get("filters", {})

        if not isinstance(filters, dict):
            raise QueryGuardError(
                "Filters must be a dictionary"
            )

        for field, value in filters.items():

            if field not in FIELD_PATHS:
                raise QueryGuardError(
                    f"Unsupported filter: {field}"
                )

            values = (
                value if isinstance(value, list)
                else [value]
            )

            if not values or len(values) > 20:
                raise QueryGuardError(
                    "Invalid filter list size"
                )

            for item in values:

                if type(item) not in (str, int):
                    raise QueryGuardError(
                        "Invalid filter value type"
                    )

                if isinstance(item, str) and (
                    not item.strip()
                    or len(item) > 1024
                ):
                    raise QueryGuardError(
                        "Invalid filter string"
                    )

        if query.get("source") not in (None, "wazuh"):
            raise QueryGuardError(
                "Unsupported source selector"
            )

        if "limit" in query and type(query["limit"]) is not int:
            raise QueryGuardError("Invalid limit type")

        required = {
            "get_process_tree": "process_guid",
            "get_by_technique": "mitre_id",
        }

        required_field = required.get(query["tool"])

        for key in ("process_guid", "mitre_id"):

            if key in query and key != required_field:
                raise QueryGuardError(
                    f"Unexpected parameter: {key}"
                )

        if required_field:
            value = query.get(required_field)

            if (
                not isinstance(value, str)
                or not value.strip()
                or len(value) > 128
            ):
                raise QueryGuardError(
                    f"Required parameter: {required_field}"
                )

        clean = validate_scoped_query(query, self.authorized_hosts, self.scope_start, self.scope_end)

        # Reuse the original store's scope validation.
        base_query = {
            key: value
            for key, value in clean.items()
            if key not in {
                "filters",
                "process_guid",
                "mitre_id",
            }
        }

        base_query["tool"] = "get_events"

        where, params, limit = super()._prepare(
            base_query
        )

        # Apply approved filtering before COUNT or SELECT.
        where += " AND matches_query(payload, ?) = 1"

        params = (
            *params,
            json.dumps(clean, sort_keys=True),
        )

        return where, params, limit
