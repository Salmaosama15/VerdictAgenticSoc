from __future__ import annotations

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
) -> list[CandidateControl]:
    """Map only grounded TTP matches to conservative, host-scoped control candidates."""
    controls = []
    ordered_hosts = sorted({host.strip().lower() for host in hosts if isinstance(host, str) and host.strip()})
    default_host = ordered_hosts[0] if ordered_hosts else "unknown-host"

    for match in ttp_matches:
        if not isinstance(match, TTPMatch) or not match.supporting_event_ids:
            continue
        name, rationale = CONTROL_METADATA.get(
            match.technique_id,
            (f"Review {match.technique_id}", f"Review evidence-backed {match.technique_name} activity"),
        )
        confidence = match.confidence if evidence_sufficient else min(match.confidence, 0.49)
        controls.append(CandidateControl(
            control_id=f"C-{match.technique_id}",
            name=name,
            target_host=default_host,
            rationale=(
                f"{rationale}; grounded by event IDs: {', '.join(match.supporting_event_ids)}"
            ),
            clear_to_apply=bool(evidence_sufficient and match.confidence >= 0.7),
            confidence=confidence,
        ))
    return controls
