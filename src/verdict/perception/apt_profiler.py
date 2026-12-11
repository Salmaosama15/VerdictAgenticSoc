from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from verdict.perception.schemas import (
    TimelineEntry,
    TTPMatch,
    extract_event_id,
    parse_timestamp,
)

DEFAULT_TECHNIQUE_METADATA: dict[str, tuple[str, str]] = {
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1078": ("Valid Accounts", "Defense Evasion / Persistence"),
    "T1547": ("Boot or Logon Autostart Execution", "Persistence"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
}


@dataclass
class ProfileResult:
    """Output of APT behavioral profiling: ordered timeline and grounded TTP matches."""

    timeline: list[TimelineEntry]
    ttp_matches: list[TTPMatch]
    dropped_ungrounded_ttp_count: int = 0
    dropped_ungrounded_event_count: int = 0
    duplicate_event_count: int = 0
    excluded_noise_support_count: int = 0
    noise_only_techniques: list[str] = field(default_factory=list)


def _extract_host(event: dict[str, Any], default_host: str) -> str:
    """Extract host name from normalized or Wazuh/Sysmon/Suricata/CALDERA event dicts."""
    for key in ("host", "agent_name", "hostname"):
        value = event.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()

    agent = event.get("agent")
    if isinstance(agent, dict):
        agent_name = agent.get("name")
        if isinstance(agent_name, str) and agent_name.strip():
            return agent_name.strip()

    return default_host


def _extract_timestamp(event: dict[str, Any]):
    """Parse and return a timezone-aware UTC timestamp from an event dict."""
    for key in ("timestamp", "@timestamp", "event_time", "created_at"):
        value = event.get(key)
        if value is not None:
            return parse_timestamp(value)
    event_id = extract_event_id(event) or "<unknown>"
    raise ValueError(f"Event '{event_id}' is missing a valid timestamp")


def _extract_description(event: dict[str, Any]) -> str:
    """Build a concise description for a timeline entry."""
    for key in ("description", "summary", "message", "command_line", "rule_description"):
        value = event.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()

    rule = event.get("rule")
    if isinstance(rule, dict):
        rule_desc = rule.get("description")
        if isinstance(rule_desc, str) and rule_desc.strip():
            return rule_desc.strip()

    source = event.get("source")
    if isinstance(source, str) and source.strip():
        return f"Observed {source.strip()} telemetry event"
    return "Observed security telemetry event"


def _extract_event_techniques(event: dict[str, Any]) -> list[str]:
    """Extract normalized MITRE ATT&CK technique IDs explicitly attached to an event."""
    techniques: list[str] = []

    for single_key in ("technique_id", "mitre_id"):
        val = event.get(single_key)
        if isinstance(val, str) and val.strip():
            techniques.append(val.strip().upper())

    for list_key in ("technique_ids", "mitre_ids", "ttp_ids"):
        vals = event.get(list_key)
        if isinstance(vals, list):
            for item in vals:
                if isinstance(item, str) and item.strip():
                    techniques.append(item.strip().upper())

    return list(dict.fromkeys(techniques))


def _is_benign_noise(event: dict[str, Any]) -> bool:
    """Detect whether a normalized event was already flagged as benign/noise."""
    return (
        event.get("is_noise") is True
        or event.get("is_benign") is True
        or event.get("is_benign_noise") is True
    )


def _safe_confidence(raw_val: Any, default: float = 0.7) -> float:
    """
    Clamp numeric confidence to [0.0, 1.0].

    Fail-safe: NaN, bools and non-numeric values map to `default` (never to maximum confidence);
    +/-inf clamp to 1.0 / 0.0.
    """
    if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
        return default
    val = float(raw_val)
    if math.isnan(val):
        return default
    if math.isinf(val):
        return 1.0 if val > 0 else 0.0
    return max(0.0, min(1.0, val))


def build_profile(
    events: list[dict[str, Any]],
    ttp_hints: list[dict[str, Any] | str] | None = None,
    default_host: str = "unknown-host",
    strict_technique_grounding: bool = False,
    allow_noise_grounding: bool = False,
) -> ProfileResult:
    """
    Build a chronological attack timeline and event-grounded TTP matches.

    - Drops non-dict events or events without a valid event ID or timestamp.
    - Counts duplicate event IDs separately (first occurrence wins).
    - When `strict_technique_grounding=True`, requires supporting events to carry the
      matching technique ID (or fallback to verified events tagged with that technique).
    - Noise-flagged events stay in the timeline but cannot support TTP matches unless
      `allow_noise_grounding=True`.
    - Hints for the same technique are MERGED: supporting event IDs are unioned (order preserved),
      the first grounded hint supplies name/tactic, and confidence is the maximum seen.
      A hint that grounds nothing is dropped and counted.
    """
    if type(allow_noise_grounding) is not bool:
        raise TypeError("allow_noise_grounding must be a bool")

    verified_events: dict[str, dict[str, Any]] = {}
    timeline: list[TimelineEntry] = []
    dropped_events = 0
    duplicate_events = 0

    for raw_event in events:
        if not isinstance(raw_event, dict):
            dropped_events += 1
            continue

        event_id = extract_event_id(raw_event)
        if not event_id:
            dropped_events += 1
            continue

        try:
            ts = _extract_timestamp(raw_event)
        except (ValueError, TypeError):
            dropped_events += 1
            continue

        if event_id in verified_events:
            duplicate_events += 1
            continue

        verified_events[event_id] = raw_event
        host = _extract_host(raw_event, default_host)
        event_techs = _extract_event_techniques(raw_event)
        source = (
            raw_event.get("source").strip()
            if isinstance(raw_event.get("source"), str) and raw_event.get("source").strip()
            else None
        )

        timeline.append(
            TimelineEntry(
                timestamp=ts,
                host=host,
                description=_extract_description(raw_event),
                event_ids=[event_id],
                technique_id=event_techs[0] if event_techs else None,
                source=source,
                is_benign_noise=_is_benign_noise(raw_event),
            )
        )

    timeline.sort(key=lambda entry: (entry.timestamp, entry.event_ids[0]))

    event_ids_by_technique: dict[str, list[str]] = {}
    for event_id, ev in verified_events.items():
        for tech_id in _extract_event_techniques(ev):
            event_ids_by_technique.setdefault(tech_id, []).append(event_id)

    # technique_id -> accumulated match data (insertion order == first grounded hint order)
    merged: dict[str, dict[str, Any]] = {}
    dropped_ttps = 0
    excluded_noise_supports: set[tuple[str, str]] = set()
    noise_only_techniques: list[str] = []

    for hint in ttp_hints or []:
        if isinstance(hint, str):
            tech_id = hint.strip().upper()
            requested_ids = event_ids_by_technique.get(tech_id, [])
            default_name, default_tactic = DEFAULT_TECHNIQUE_METADATA.get(tech_id, (tech_id, None))
            name = default_name
            tactic = default_tactic
            confidence = 0.65
        elif isinstance(hint, dict):
            raw_tech = hint.get("technique_id") or hint.get("id") or ""
            tech_id = str(raw_tech).strip().upper()
            raw_ev_ids = hint.get("supporting_event_ids") or hint.get("event_ids") or []

            # Reject a bare string passed as supporting_event_ids so characters are never split.
            if isinstance(raw_ev_ids, str):
                dropped_events += 1
                requested_ids = []
            elif isinstance(raw_ev_ids, list):
                requested_ids = []
                for eid in raw_ev_ids:
                    if isinstance(eid, str) and eid.strip():
                        requested_ids.append(eid.strip())
                    else:
                        dropped_events += 1
            else:
                requested_ids = []

            if not requested_ids:
                requested_ids = event_ids_by_technique.get(tech_id, [])

            default_name, default_tactic = DEFAULT_TECHNIQUE_METADATA.get(tech_id, (tech_id, None))
            name = str(hint.get("technique_name") or hint.get("name") or default_name).strip()
            tactic_raw = hint.get("tactic") or default_tactic
            tactic = str(tactic_raw).strip() if tactic_raw else None
            confidence = _safe_confidence(hint.get("confidence"), default=0.7)
        else:
            dropped_ttps += 1
            continue

        if not tech_id:
            dropped_ttps += 1
            continue

        grounded_ids: list[str] = []
        for eid in dict.fromkeys(requested_ids):
            ev = verified_events.get(eid)
            if ev is None:
                dropped_events += 1
                continue
            if _is_benign_noise(ev) and not allow_noise_grounding:
                excluded_noise_supports.add((tech_id, eid))
                continue
            if strict_technique_grounding and tech_id not in _extract_event_techniques(ev):
                dropped_events += 1
                continue
            grounded_ids.append(eid)

        if not grounded_ids:
            dropped_ttps += 1
            if (
                any(noise_technique == tech_id for noise_technique, _ in excluded_noise_supports)
                and tech_id not in noise_only_techniques
            ):
                noise_only_techniques.append(tech_id)
            continue

        entry = merged.get(tech_id)
        if entry is None:
            merged[tech_id] = {
                "name": name,
                "tactic": tactic,
                "confidence": confidence,
                "ids": list(grounded_ids),
                "seen": set(grounded_ids),
            }
        else:
            for eid in grounded_ids:
                if eid not in entry["seen"]:
                    entry["seen"].add(eid)
                    entry["ids"].append(eid)
            entry["confidence"] = max(entry["confidence"], confidence)

    ttp_matches = [
        TTPMatch(
            technique_id=tech_id,
            technique_name=data["name"],
            tactic=data["tactic"],
            confidence=data["confidence"],
            supporting_event_ids=data["ids"],
        )
        for tech_id, data in merged.items()
    ]

    return ProfileResult(
        timeline=timeline,
        ttp_matches=ttp_matches,
        dropped_ungrounded_ttp_count=dropped_ttps,
        dropped_ungrounded_event_count=dropped_events,
        duplicate_event_count=duplicate_events,
        excluded_noise_support_count=len(excluded_noise_supports),
        noise_only_techniques=noise_only_techniques,
    )