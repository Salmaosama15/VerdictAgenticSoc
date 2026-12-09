"""Bounded, metadata-only incident context for defensive evidence planning."""

import json
from collections import Counter

from verdict.layer1_perception.evidence_queries import LIBRARY
from verdict.layer1_perception.evidence_store import matches_query
from verdict.layer1_perception.query_tools import unpack_payload

MAX_CONTEXT_HOSTS = 16
MAX_QUERY_HISTORY = 12


def library_query_name(query):
    """Identify exact approved library selectors without exposing raw filter values."""
    for name, item in LIBRARY.items():
        filters = {field: sorted({v.casefold() for v in values}) for field, values in item.filters}
        if query["tool"] == item.tool and query["filters"] == filters:
            return name
    return None


def summarize_context(initial, retrieved, audit, active_hosts):
    """Summarize evidence types and retrieval outcomes without raw payload values.

    Library counts overlap; they describe known records, not database completeness.
    """
    hosts = sorted(active_hosts)
    shown = hosts[:MAX_CONTEXT_HOSTS]
    evidence = {**initial, **retrieved}
    by_host = {host: Counter() for host in shown}
    predicates = {
        name: json.dumps({"tool": item.tool, "filters": dict(item.filters)})
        for name, item in LIBRARY.items()
    }
    # Convert immutable library tuples to JSON lists through serialization.
    for event in evidence.values():
        host = event["host"]
        if host not in by_host:
            continue
        counts = by_host[host]
        counts["known_records"] += 1
        try:
            payload = unpack_payload(event["payload"])
        except (TypeError, ValueError):
            counts["unreadable_records"] += 1
            continue
        for name, predicate in predicates.items():
            if matches_query(payload, predicate):
                counts[name] += 1

    # No event IDs, command lines, identities, address values or raw filter values.
    history = [entry for entry in audit if entry["method"] in ("fallback", "llm", "pivot")]
    keys = (
        "gap_id", "method", "status", "host", "tool", "start", "end", "rejection_reason",
        "query_name", "filter_fields",
        "matched_count", "total_matched_count", "known_matched_count", "returned_count",
    )
    return {
        "initial_record_count": len(initial),
        "retrieved_record_count": len(retrieved),
        "known_record_count": len(evidence),
        "hosts_omitted": len(hosts) - len(shown),
        "by_host": {host: dict(counts) for host, counts in by_host.items()},
        "recent_queries": [
            {key: entry[key] for key in keys if key in entry}
            for entry in history[-MAX_QUERY_HISTORY:]
        ],
        "older_queries_omitted": max(0, len(history) - MAX_QUERY_HISTORY),
    }
