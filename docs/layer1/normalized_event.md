# Layer 1 — NormalizedEvent and IncidentGroup Schema

*Draft for issue #5. Posted for team review before noise rules are finalized.*

## NormalizedEvent

| Field | Type | Meaning |
|---|---|---|
| `event_id` | str | The Wazuh event id, or a SHA-256-based fallback (traceability) |
| `ts` | str \| None | UTC timestamp, ISO 8601 |
| `host` | str \| None | Endpoint alias (e.g. `win-victim-01`) |
| `source_type` | str | `wazuh_sysmon` \| `wazuh_security` \| `wazuh_powershell` \| `suricata` \| `unknown` |
| `event_kind` | str | `process_create` \| `network_connection` \| `script_block` \| `flow` \| `dns` \| `alert` \| `stats` \| `unknown` |
| `process_name`, `process_id` | str/int \| None | Process; PID always an integer (hex strings like `0x1df4` are converted) |
| `parent_process_name`, `parent_process_id` | str/int \| None | Parent process |
| `command_line` | str \| None | Full command line or PowerShell script block text |
| `user` | str \| None | Account, lowercased, domain prefix stripped |
| `src_ip`, `src_port`, `dest_ip`, `dest_port`, `protocol` | \| None | Network fields (Suricata) |
| `rule_id`, `rule_description`, `rule_level`, `mitre_ids` | \| None | Wazuh rule data when present |
| `is_noise`, `noise_reason` | bool, str \| None | Set by noise rules; never deletes the event |
| `raw_ref` | str \| None | Pointer back to the raw event's own id |

## IncidentGroup

| Field | Type | Meaning |
|---|---|---|
| `group_id` | str | Hash of its member event ids |
| `hosts` | list[str] | Hosts involved |
| `start_ts`, `end_ts` | str | Window covered |
| `event_ids` | list[str] | Member NormalizedEvent ids |
| `shared_entities` | dict | `{"users": [...], "ips": [...]}` |
| `group_reason` | str | Which linking rule(s) applied |
| `counts` | dict | e.g. `{"event_count": N}` |
| `nearby_noise_event_ids` | list[str] | Noise events in the same window, kept for audit |

## Design choices (change these in code if the team disagrees)

- `MITRE_WINDOW_SECONDS = 60` — any event within 60s of a MITRE-tagged alert is protected from noise flagging.
- `GROUP_TIME_GAP_SECONDS = 300` (5 minutes) — same-host events within this gap link into one group.
- Safety override runs **before** noise rules and always wins: encoded PowerShell, external-IP traffic, LSASS access, or proximity to a MITRE-tagged event all protect an event from ever being flagged as noise, regardless of what noise rules say.
- CALDERA (`caldera` source type) is intentionally **not** normalized by this pipeline. Ground truth is read only inside tests, to verify attack events are never flagged as noise.
- "External IP" currently excludes `10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.0/8`, `172.16.0.0/12`, and `100.64.0.0/10` (Tailscale's CGNAT range) as internal. Revisit this list once the team's actual network layout is confirmed.


## Changes in this PR
- NormalizedEvent: new optional field `target_process_name` (Sysmon 8/10 target image).
- event_kind now also: dns_query, registry_event, file_create, image_load,
  create_remote_thread, process_access, logon, special_privileges,
  credential_read, group_enumeration.
- event_id is made unique (Wazuh ids repeat); raw_ref keeps the original.
- Safety override: HARD (encoded PowerShell, external IP, LSASS) never flaggable;
  SOFT (near MITRE alert) flaggable only by rules with override_soft_protection: true.
- Noise rule `ghosts_lineage`: flags GHOSTS processes and descendants by process
  instance (pid + start time) so reused PIDs cannot leak the flag.
- group_events(mode="time"|"entity"): "time" is the original behaviour (default);
  "entity" groups by process tree and shared entities, and run_pipeline uses it.