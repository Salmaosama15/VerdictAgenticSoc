
"""
VERDICT Task #6 - NOna
Approved telemetry field mapping.

Maps logical evidence fields to known Wazuh JSON
paths. This module does not execute queries or
generate investigation strategies.
"""

import json

FIELD_PATHS = {
    "image": (
        "data.win.eventdata.image",
        "data.win.eventdata.newProcessName",
    ),
    "command_line": (
        "data.win.eventdata.commandLine",
    ),
    "parent_image": (
        "data.win.eventdata.parentImage",
        "data.win.eventdata.parentProcessName",
    ),
    "process_guid": (
        "data.win.eventdata.processGuid",
    ),
    "parent_guid": (
        "data.win.eventdata.parentProcessGuid",
    ),
    "file_target": (
        "data.win.eventdata.targetFilename",
    ),
    "net_dst": (
        "data.dest_ip",
        "data.win.eventdata.destinationIp",
    ),
    "net_src": (
        "data.src_ip",
        "data.win.eventdata.sourceIp",
        "data.win.eventdata.ipAddress",
    ),
    "auth_workstation": (
        "data.win.eventdata.workstationName",
    ),
    "logon_type": (
        "data.win.eventdata.logonType",
    ),
    "user": (
        "data.win.eventdata.user",
        "data.win.eventdata.targetUserName",
        "data.win.eventdata.subjectUserName",
    ),
    "rule_id": (
        "rule.id",
    ),
    "rule_level": (
        "rule.level",
    ),
    "mitre": (
        "rule.mitre.id",
    ),
    "event_type": (
        "data.event_type",
    ),
    "windows_event_id": (
        "data.win.system.eventID",
    ),
    "provider": (
        "data.win.system.providerName",
    ),
    "net_src_port": (
        "data.src_port",
        "data.win.eventdata.sourcePort",
    ),
    "net_dst_port": (
        "data.dest_port",
        "data.win.eventdata.destinationPort",
    ),
    "net_protocol": (
        "data.proto",
        "data.win.eventdata.protocol",
    ),
    "net_app_proto": (
        "data.app_proto",
    ),
}


def unpack_payload(payload):
    """Accept a stored JSON payload or dictionary."""

    if isinstance(payload, str):
        payload = json.loads(payload)

    if not isinstance(payload, dict):
        # Preserve the existing malformed-telemetry exception contract.
        raise ValueError("Invalid telemetry payload")  # noqa: TRY004

    obj = payload.get("_source", payload)

    if not isinstance(obj, dict):
        # Preserve the existing malformed-telemetry exception contract.
        raise ValueError("Invalid telemetry wrapper")  # noqa: TRY004

    return obj


def get_path(obj, path):
    """Read a fixed, approved nested JSON path."""

    current = obj

    for key in path.split("."):
        if not isinstance(current, dict):
            return None

        if key not in current:
            return None

        current = current[key]

    return current


def extract_field(payload, field):
    """Return available values for a logical field."""

    if field not in FIELD_PATHS:
        raise ValueError(
            f"Unsupported telemetry field: {field}"
        )

    obj = unpack_payload(payload)

    values = []

    for path in FIELD_PATHS[field]:

        value = get_path(obj, path)

        if value is None:
            continue

        candidates = (
            value if isinstance(value, list)
            else [value]
        )

        for item in candidates:
            if type(item) not in (str, int, float):
                continue

            if item not in values:
                values.append(item)

    return values


def extract_evidence_fields(payload):
    """Extract only supported logical evidence fields."""

    obj = unpack_payload(payload)

    result = {}

    for field in FIELD_PATHS:

        values = extract_field(obj, field)

        if values:
            result[field] = values

    return result
