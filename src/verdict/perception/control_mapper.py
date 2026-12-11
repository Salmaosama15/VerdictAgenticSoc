from __future__ import annotations

from collections.abc import Mapping

from verdict.perception.schemas import CandidateControl, TTPMatch

CONTROL_METADATA = {
    "T1059": ("PowerShell and script execution review", "Review script and command-line controls"),
    "T1059.001": ("PowerShell execution controls", "Restrict or audit encoded and interactive PowerShell"),
    "T1003": ("Credential dumping protection", "Monitor LSASS and credential access controls"),
    "T1003.001": ("LSASS credential protection", "Restrict LSASS access and enable credential protections"),
    "T1021": ("Remote service access controls", "Verify remote-service authentication and authorization"),
    "T1021.001": ("Remote Desktop access controls", "Restrict RDP and validate authorized sessions"),
    "T1071": ("Application-layer C2 controls", "Review application-layer traffic and destination allowlists"),
    "T1078": ("Valid-account controls", "Review privileged and anomalous account activity"),
    "T1547": ("Autostart persistence controls", "Review persistence locations and startup authorization"),
    "T1041": ("Exfiltration controls", "Review outbound transfers and destination boundaries"),
}


def map_candidate_controls(
    ttp_matches: list[TTPMatch],
    hosts: list[str],
    *,
    evidence_sufficient: bool,
    event_hosts: Mapping[str, str] | None = None,
) -> list[CandidateControl]:
    """Map only grounded TTP matches to conservative, host-scoped control candidates."""
    controls = []
    ordered_hosts = sorted({host.strip().lower() for host in hosts if isinstance(host, str) and host.strip()})
    default_host = ordered_hosts[0] if ordered_hosts else "unknown-host"

    for match in ttp_matches:
        if not isinstance(match, TTPMatch) or not match.supporting_event_ids:
            continue
        host_event_ids: dict[str, list[str]] = {}
        if event_hosts is not None:
            for event_id in match.supporting_event_ids:
                host = event_hosts.get(event_id)
                if isinstance(host, str) and host.strip():
                    normalized_host = host.strip().lower()
                    host_event_ids.setdefault(normalized_host, []).append(event_id)
            target_hosts = sorted(host_event_ids)
            if not target_hosts:
                continue
        else:
            target_hosts = [default_host]

        name, rationale = CONTROL_METADATA.get(
            match.technique_id,
            (f"Review {match.technique_id}", f"Review evidence-backed {match.technique_name} activity"),
        )
        confidence = match.confidence if evidence_sufficient else min(match.confidence, 0.49)
        for target_host in target_hosts:
            supporting_ids = (
                host_event_ids[target_host]
                if event_hosts is not None
                else match.supporting_event_ids
            )
            control_id = f"C-{match.technique_id}"
            if len(target_hosts) > 1:
                control_id = f"{control_id}-{target_host}"
            controls.append(CandidateControl(
                control_id=control_id,
                name=name,
                target_host=target_host,
                rationale=f"{rationale}; grounded by event IDs: {', '.join(supporting_ids)}",
                clear_to_apply=bool(evidence_sufficient and match.confidence >= 0.7),
                confidence=confidence,
            ))
    return controls
