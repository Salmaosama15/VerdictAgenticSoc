"""Deterministic, bounded evidence groups; raw identifiers remain local."""

from collections import defaultdict

from verdict.layer1_perception.infrastructure_rank import classify_evidence
from verdict.layer1_perception.query_tools import (
    extract_field,
    get_path,
    unpack_payload,
)

MAX_GROUPS = 24
NETWORK_TYPES = frozenset({"alert", "flow", "dns", "mdns", "http", "tls", "quic", "fileinfo", "dhcp", "anomaly"})
WINDOWS_TYPES = {
    "microsoft-windows-security-auditing": {
        "4624": "logon_success", "4625": "logon_failure", "4648": "explicit_credentials",
        "4672": "privileged_session", "4768": "kerberos_tgt", "4769": "kerberos_service",
        "4688": "process_creation", "4634": "logoff",
    },
    "microsoft-windows-sysmon": {
        "1": "process_creation", "3": "network_connection", "11": "file_creation",
        "12": "registry_object", "13": "registry_value", "22": "dns_query",
    },
    "microsoft-windows-powershell": {"4104": "script_block", "4103": "module_logging"},
}
LOGON_TYPES = frozenset({"2", "3", "4", "5", "7", "8", "9", "10", "11", "12", "13"})


def _first(payload, field):
    values = extract_field(payload, field)
    return str(values[0]).casefold() if values else ""


def _classification(payload):
    provider = _first(payload, "provider")
    event_id = _first(payload, "windows_event_id")
    event_type = _first(payload, "event_type")
    category = WINDOWS_TYPES.get(provider, {}).get(event_id)
    logon_type = None
    if category in ("logon_success", "logon_failure"):
        data = get_path(payload, "data.win.eventdata")
        if isinstance(data, dict):
            value = str(next((v for k, v in data.items() if k.casefold() == "logontype"), ""))
            logon_type = value if value in LOGON_TYPES else None
    if category is None:
        if event_type in NETWORK_TYPES:
            category = "network_" + event_type
        elif extract_field(payload, "net_dst") or extract_field(payload, "net_src"):
            category = "network_reference"
        elif extract_field(payload, "image"):
            category = "process_reference"
        else:
            category = "other"
    security = classify_evidence(payload)["security_signal"]
    return category, logon_type, security


def aggregate_evidence(evidence, active_hosts):
    """Group known rows by host, event semantics and security signal.

    Public summaries contain fixed vocabulary and timestamps only, not raw fields.
    References are separate, local and scoped to this particular summary snapshot.
    """
    buckets = defaultdict(list)
    for event_id, row in evidence.items():
        if row["host"] not in active_hosts:
            continue
        try:
            category, logon_type, security = _classification(unpack_payload(row["payload"]))
        except (TypeError, ValueError):
            category, logon_type, security = "unreadable", None, False
        buckets[(row["host"], category, logon_type, security)].append((row["timestamp"], event_id))
    ordered = sorted(buckets, key=lambda key: (not key[3], -len(buckets[key]), key[0], key[1], key[2] or ""))
    groups = []
    references = {}
    for index, key in enumerate(ordered[:MAX_GROUPS], 1):
        host, category, logon_type, security = key
        records = sorted(buckets[key])
        group_id = f"group-{index}"
        groups.append({
            "group_id": group_id, "host": host, "category": category,
            "logon_type": logon_type, "security_signal": security, "count": len(records),
            "first_seen": records[0][0], "last_seen": records[-1][0],
        })
        references[group_id] = [event_id for _, event_id in records]
    return {
        "groups": groups,
        "omitted_groups": max(0, len(ordered) - MAX_GROUPS),
        "omitted_records": sum(len(buckets[key]) for key in ordered[MAX_GROUPS:]),
    }, references
