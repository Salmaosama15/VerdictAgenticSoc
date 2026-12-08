
"""NOna infrastructure-aware candidate prioritization."""

from verdict.layer1_perception.cross_host import (
    authentication_context,
    discover_candidates,
)
from verdict.layer1_perception.query_tools import extract_field

INFRASTRUCTURE_PROTOCOLS = frozenset({
    "dns",
    "mdns",
})

OTHER_EVENT_TYPES = frozenset({
    "http",
    "tls",
    "quic",
    "fileinfo",
})

HIGH_SEVERITY_THRESHOLD = 10


def field_values(payload, field):
    """Return normalized telemetry field values."""

    return {
        str(value).strip().casefold()
        for value in extract_field(payload, field)
        if str(value).strip()
    }


def classify_evidence(payload):
    """Classify communication context independently of security signals."""

    event_types = field_values(payload, "event_type")
    applications = field_values(payload, "net_app_proto")
    techniques = field_values(payload, "mitre")
    levels = field_values(payload, "rule_level")

    high_severity = any(
        level.isdigit()
        and int(level) >= HIGH_SEVERITY_THRESHOLD
        for level in levels
    )

    security_signal = (
        "alert" in event_types
        or bool(techniques)
        or high_severity
    )

    if (
        event_types & INFRASTRUCTURE_PROTOCOLS
        or applications & INFRASTRUCTURE_PROTOCOLS
    ):
        context = "infrastructure"

    elif (
        authentication_context(payload) in {"remote_logon", "kerberos", "explicit_credentials"}
        or event_types & OTHER_EVENT_TYPES
        or applications - {
            "unknown",
            "failed",
            "none",
            "null",
        }
    ):
        context = "other"

    else:
        context = "unknown"

    return {
        "context": context,
        "security_signal": security_signal,
    }


def rank_candidates(candidates, evidence):
    """Prioritize candidates without removing evidence."""

    ranked = []

    for candidate in candidates:

        item = dict(candidate)

        counts = {
            "infrastructure": 0,
            "other": 0,
            "unknown": 0,
        }

        security_count = 0
        missing_count = 0

        for event_id in set(candidate["evidence_ids"]):

            event = evidence.get(event_id)

            if event is None or event.get("payload") is None:
                missing_count += 1
                counts["unknown"] += 1
                continue

            classification = classify_evidence(
                event["payload"]
            )

            counts[classification["context"]] += 1

            if classification["security_signal"]:
                security_count += 1

        if security_count:
            priority = "security_signal"
            tier = 1

        elif counts["other"]:
            priority = "other_communication"
            tier = 2

        elif counts["unknown"] or not counts["infrastructure"]:
            priority = "unknown"
            tier = 3

        else:
            priority = "infrastructure_only"
            tier = 4

        item.update({
            "context_counts": counts,
            "security_signal_count": security_count,
            "missing_evidence_count": missing_count,
            "investigation_priority": priority,
            "priority_tier": tier,
        })

        ranked.append(item)

    return sorted(
        ranked,
        key=lambda item: (
            item["priority_tier"],
            item["candidate_host"],
            item["observed_on"],
        ),
    )
def discover_ranked_candidates(evidence, inventory):
    """Discover and prioritize cross-host evidence relationships."""

    candidates = discover_candidates(
        evidence.values(),
        inventory,
    )

    return rank_candidates(candidates, evidence)
