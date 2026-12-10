"""Approved reusable evidence queries for NOna."""

from dataclasses import dataclass
from types import MappingProxyType

from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.strict_query_guard import validate_scoped_query


@dataclass(frozen=True)
class EvidenceQuery:
    """Immutable definition of an approved evidence request."""

    description: str
    tool: str
    filters: tuple[tuple[str, tuple[str, ...]], ...] = ()
    related_techniques: tuple[str, ...] = ()


LIBRARY = MappingProxyType({
    "authentication_events": EvidenceQuery(
        description="Windows authentication successes and failures",
        tool="get_events",
        filters=(
            (
                "provider",
                ("Microsoft-Windows-Security-Auditing",),
            ),
            (
                "windows_event_id",
                ("4624", "4625"),
            ),
        ),
        related_techniques=("T1078",),
    ),
    "sysmon_process_creation": EvidenceQuery(
        description="Sysmon process creation records",
        tool="get_events",
        filters=(
            (
                "provider",
                ("Microsoft-Windows-Sysmon",),
            ),
            (
                "windows_event_id",
                ("1",),
            ),
        ),
    ),
    "windows_process_creation": EvidenceQuery(
        description="Windows Security process creation records",
        tool="get_events",
        filters=(
            (
                "provider",
                ("Microsoft-Windows-Security-Auditing",),
            ),
            (
                "windows_event_id",
                ("4688",),
            ),
        ),
    ),
    "file_creation": EvidenceQuery(
        description="Recorded file creation activity",
        tool="get_file_writes",
    ),
    "network_activity": EvidenceQuery(
        description="Recorded network communication",
        tool="get_network",
    ),
    "high_severity_events": EvidenceQuery(
        description="High-severity security evidence",
        tool="get_high_severity",
    ),
})


REQUIRED_KEYS = frozenset({
    "query_name",
    "host",
    "start",
    "end",
})

ALLOWED_KEYS = REQUIRED_KEYS | {"limit"}


def library_catalog():
    """Expose approved query names and descriptions."""

    return [
        {
            "query_name": name,
            "description": definition.description,
            "related_techniques": list(
                definition.related_techniques
            ),
        }
        for name, definition in LIBRARY.items()
    ]


def build_library_query(
    request,
    authorized_hosts,
    scope_start,
    scope_end,
):
    """Expand a named query and apply shared scope validation."""

    if not isinstance(request, dict):
        raise QueryGuardError(
            "Library request must be an object"
        )

    keys = set(request)

    if not REQUIRED_KEYS <= keys:
        raise QueryGuardError(
            "Missing required library query fields"
        )

    if keys - ALLOWED_KEYS:
        raise QueryGuardError(
            "Unsupported library query fields"
        )

    name = request["query_name"]

    if not isinstance(name, str) or name not in LIBRARY:
        raise QueryGuardError(
            "Unknown evidence query name"
        )

    definition = LIBRARY[name]

    query = {
        "tool": definition.tool,
        "host": request["host"],
        "start": request["start"],
        "end": request["end"],
        "limit": request.get("limit", 100),
        "source": "wazuh",
        "filters": {
            field: list(values)
            for field, values in definition.filters
        },
    }

    return validate_scoped_query(
        query,
        authorized_hosts,
        scope_start,
        scope_end,
    )
