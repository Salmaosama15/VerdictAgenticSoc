# Layer 1 normalized event and incident group

Stage A normalizes raw Perception telemetry into `NormalizedEvent` records, marks
noise without deleting records, and groups timestamped, non-noise events into
`IncidentGroup` objects. `run_pipeline()` uses entity-based grouping.

## NormalizedEvent

| Field | Type | Meaning |
|---|---|---|
| `event_id` | `str` | Unique normalized ID; repeated source IDs receive a deterministic suffix. |
| `raw_ref` | `str \| None` | Original source ID used to trace the normalized event. |
| `ts` | `str \| None` | UTC ISO-8601 timestamp; missing or invalid values are not grouped. |
| `normalization_error` | `str \| None` | `missing_timestamp`, `invalid_timestamp`, or `normalization_failed:<type>` when normalization cannot produce a complete record. |
| `host` | `str \| None` | Endpoint name from the source event. |
| `source_type` | `str` | For example `wazuh_sysmon`, `wazuh_security`, `wazuh_powershell`, `suricata`, or `unknown`. |
| `event_kind` | `str` | Normalized activity category such as `process_create`, `network_connection`, `logon`, `dns_query`, or `unknown`. |
| Process fields | Optional strings/integers | Process, parent, target process, IDs, and command line where available. |
| Network fields | Optional strings/integers | Source/destination addresses and ports, plus protocol. |
| Rule fields | Optional values | Rule ID, description, severity, and ATT&CK IDs from telemetry. |
| `is_noise` / `noise_reason` | `bool` / `str \| None` | Noise classification; the record remains available for timeline and audit. |

`run_pipeline(events)` retains the historical `(normalized, groups)` return.
Use `run_pipeline(events, include_stats=True)` to receive a third `IngestStats`
value with input, normalization, timestamp, duplicate-ID, noise, and group
counts. The integrated orchestrator also reports raw-load rejection counts.

## IncidentGroup

| Field | Type | Meaning |
|---|---|---|
| `group_id` | `str` | Stable ID derived from member event IDs. |
| `hosts` | `list[str]` | Hosts represented by grouped events. |
| `start_ts` / `end_ts` | `str \| None` | First and last timestamps in the group. |
| `event_ids` | `list[str]` | IDs of valid, non-noise member events. |
| `shared_entities` | `dict` | Shared users or network entities used for correlation. |
| `group_reason` / `counts` | `str` / `dict` | Grouping explanation and event counts. |
| `nearby_noise_event_ids` | `list[str]` | Noise IDs retained for audit, not treated as group evidence. |

## Noise and safety behavior

- Safety protection runs before noise rules. Hard-protected signals include
  encoded PowerShell, external-IP traffic, and LSASS access.
- Near-MITRE protection is soft: only rules explicitly configured to override
  soft protection may still flag an event.
- `MITRE_PROTECTION_MIN_LEVEL` controls which tagged alerts anchor that window.
- The integrated `run_pipeline()` groups by process lineage and shared entities;
  the legacy `group_events(mode="time")` option remains available to callers.
- CALDERA ground truth is not loaded by the production pipeline.
