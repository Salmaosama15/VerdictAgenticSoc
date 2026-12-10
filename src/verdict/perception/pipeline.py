from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from verdict.common.scrub import exception_audit
from verdict.perception.apt_profiler import build_profile
from verdict.perception.router import (
    decide_route,
    load_prior_confirmed_techniques,
    submit_feedback,
    validate_clarity_threshold,
)
from verdict.perception.schemas import (
    AuditEntry,
    CandidateControl,
    EvidenceFetcher,
    FeedbackRecord,
    PerceptionOutput,
    SharedStoreUpdater,
    extract_event_id,
    utc_now_iso,
)
from verdict.perception.sufficiency import evaluate_sufficiency, normalize_gaps

CLARITY_COMPONENT_WEIGHTS = {
    "evidence_coverage": 1 / 3,
    "ttp_grounding": 1 / 3,
    "gap_completion": 1 / 3,
}


@dataclass
class EnrichedIncidentInput:
    """Normalized input expected by Layer 1's completion pipeline."""

    incident_id: str
    hosts: list[str]
    summary: str
    events: list[dict[str, Any]]
    ttp_hints: list[dict[str, Any] | str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    candidate_controls: list[CandidateControl] = field(default_factory=list)
    context_refs: list[str] = field(default_factory=list)


def _clean_str_list(values: Any) -> list[str]:
    """Strip, drop non-strings/blank entries, and dedupe (order preserved) AFTER stripping."""
    cleaned: list[str] = []
    seen: set[str] = set()
    for value in values or []:
        if isinstance(value, str):
            text = value.strip()
            if text and text not in seen:
                seen.add(text)
                cleaned.append(text)
    return cleaned


def _valid_controls(items: Any) -> tuple[list[CandidateControl], int]:
    """Keep only real CandidateControl objects; return (valid, number_dropped)."""
    items = list(items or [])
    valid = [c for c in items if isinstance(c, CandidateControl)]
    return valid, len(items) - len(valid)


def _validate_fetch_result(
    raw_result: object,
) -> tuple[dict[str, object], dict[str, int]]:
    """Keep only recognized fields and correctly typed fetcher values."""
    if not isinstance(raw_result, Mapping):
        raise TypeError("Evidence fetcher must return a mapping")

    validators = {
        "new_events": lambda value: isinstance(value, Mapping)
        and all(isinstance(key, str) for key in value),
        "pivoted_hosts": lambda value: isinstance(value, str),
        "ttp_hints": lambda value: isinstance(value, (str, dict)),
        "context_refs": lambda value: isinstance(value, str),
        "candidate_controls": lambda value: isinstance(value, CandidateControl),
        "remaining_missing_evidence": lambda value: isinstance(value, str),
        "resolved_gaps": lambda value: isinstance(value, str),
    }
    validated: dict[str, object] = {}
    rejected: dict[str, int] = {}
    for field_name, validate_item in validators.items():
        if field_name not in raw_result:
            continue
        raw_value = raw_result[field_name]
        if not isinstance(raw_value, list):
            rejected[field_name] = 1
            continue
        accepted: list[object] = []
        for item in raw_value:
            if validate_item(item):
                accepted.append(dict(item) if field_name == "new_events" else item)
            else:
                rejected[field_name] = rejected.get(field_name, 0) + 1
        validated[field_name] = accepted

    if "resolved" in raw_result:
        if type(raw_result["resolved"]) is bool:
            validated["resolved"] = raw_result["resolved"]
        else:
            rejected["resolved"] = 1
    return validated, rejected


def _hint_technique_ids(hints: list[dict[str, Any] | str]) -> set[str]:
    technique_ids = set()
    for hint in hints:
        if isinstance(hint, str):
            technique_id = hint
        elif isinstance(hint, dict):
            technique_id = hint.get("technique_id") or hint.get("id") or ""
        else:
            continue
        normalized = str(technique_id).strip().upper()
        if normalized:
            technique_ids.add(normalized)
    return technique_ids


def _event_technique_ids(events: list[dict[str, Any]]) -> list[str]:
    technique_ids = []
    seen = set()
    for event in events:
        if not isinstance(event, dict):
            continue
        values = [event.get("technique_id"), event.get("mitre_id")]
        for key in ("technique_ids", "mitre_ids", "ttp_ids"):
            raw_values = event.get(key)
            if isinstance(raw_values, list):
                values.extend(raw_values)
        for value in values:
            if isinstance(value, str) and value.strip():
                normalized = value.strip().upper()
                if normalized not in seen:
                    seen.add(normalized)
                    technique_ids.append(normalized)
    return technique_ids


def _clarity_confidence(
    events: list[dict[str, Any]],
    timeline_count: int,
    hints: list[dict[str, Any] | str],
    ttp_matches: list[Any],
    initial_gaps: list[str],
    remaining_gaps: list[str],
) -> tuple[float, dict[str, float]]:
    """Score evidence coverage, grounded TTPs, and gap completion equally.

    Clarity is an explanatory output metric; routing still uses candidate-control
    confidence and the evidence-sufficiency decision.
    """
    event_ids = {
        event_id
        for event in events
        if (event_id := extract_event_id(event)) is not None
    }
    evidence_coverage = timeline_count / len(event_ids) if event_ids else 0.0
    candidate_techniques = _hint_technique_ids(hints)
    grounded_techniques = {match.technique_id for match in ttp_matches}
    ttp_grounding = (
        len(candidate_techniques.intersection(grounded_techniques)) / len(candidate_techniques)
        if candidate_techniques else 0.5
    )
    gap_completion = (
        max(0, len(initial_gaps) - len(remaining_gaps)) / len(initial_gaps)
        if initial_gaps else 1.0
    )
    components = {
        "evidence_coverage": min(1.0, evidence_coverage),
        "ttp_grounding": min(1.0, ttp_grounding),
        "gap_completion": min(1.0, gap_completion),
    }
    score = sum(
        components[name] * weight
        for name, weight in CLARITY_COMPONENT_WEIGHTS.items()
    )
    return max(0.0, min(1.0, score)), components


def _refresh_summary(
    initial_summary: str,
    newly_collected_count: int,
    ttp_matches: list[Any],
    unresolved_gaps: list[str],
) -> str:
    updates = []
    if newly_collected_count:
        updates.append(
            f"NOna collection added {newly_collected_count} event(s) to the investigation."
        )
    if ttp_matches:
        grounded_matches = ", ".join(
            f"{match.technique_id} ({len(match.supporting_event_ids)} supporting event(s))"
            for match in ttp_matches
        )
        updates.append(f"Grounded ATT&CK matches: {grounded_matches}.")
    if unresolved_gaps:
        updates.append(f"{len(unresolved_gaps)} evidence gap(s) remain unresolved.")
    base = initial_summary.strip()
    return " ".join(part for part in (base, *updates) if part)


class PerceptionPipeline:
    """
    Orchestrates the final stages of Layer 1 (Perception):
    1. Bounded evidence-sufficiency loop (fetching missing evidence up to max_iterations).
    2. APT behavioral profiling (chronological timeline + event-grounded TTP matches).
    3. Control-clarity routing ('layer_3' if clear, 'layer_2' if unclear).
    4. Audit trail recording and Shared store feedback persistence + retrieval.

    Fetcher gap protocol (checked in this order): `remaining_missing_evidence` (authoritative list),
    `resolved_gaps` (names to remove), `resolved: True` (clear all). New events alone never close a gap.
    """

    def __init__(
        self,
        max_iterations: int = 3,
        evidence_fetcher: EvidenceFetcher | None = None,
        shared_store: SharedStoreUpdater | None = None,
        min_clarity_confidence: float = 0.7,
        require_all_controls_clear: bool = False,
        strict_technique_grounding: bool = False,
        allow_noise_grounding: bool = False,
        generate_candidate_controls: bool = False,
    ) -> None:
        if max_iterations < 0:
            raise ValueError(f"max_iterations must be >= 0, got {max_iterations}")
        validate_clarity_threshold(min_clarity_confidence)
        if type(allow_noise_grounding) is not bool:
            raise TypeError("allow_noise_grounding must be a bool")

        self.max_iterations = max_iterations
        self.evidence_fetcher = evidence_fetcher
        self.shared_store = shared_store
        self.min_clarity_confidence = float(min_clarity_confidence)
        self.require_all_controls_clear = require_all_controls_clear
        self.strict_technique_grounding = strict_technique_grounding
        self.allow_noise_grounding = allow_noise_grounding
        self.generate_candidate_controls = generate_candidate_controls
        self.recorded_feedback: list[FeedbackRecord] = []
        self._latest_output: PerceptionOutput | None = None
        self._pending_feedback_audit: list[dict[str, Any]] = []

    def run(self, incident: EnrichedIncidentInput) -> PerceptionOutput:
        self._latest_output = None
        working_controls, invalid_initial_controls = _valid_controls(incident.candidate_controls)

        audit: list[AuditEntry] = [
            AuditEntry(
                step="perception_start",
                detail=f"Starting Layer 1 completion for incident {incident.incident_id}",
                metadata={
                    "hosts": list(incident.hosts) if isinstance(incident.hosts, list) else [],
                    "initial_event_count": len(incident.events),
                    "max_iterations": self.max_iterations,
                    "invalid_controls_dropped": invalid_initial_controls,
                },
            )
        ]
        for entry in self._pending_feedback_audit:
            audit.append(
                AuditEntry(
                    step=entry["step"],
                    detail=entry["detail"],
                    metadata=dict(entry["metadata"]),
                )
            )
        self._pending_feedback_audit.clear()

        def _on_prior_error(exc: Exception) -> None:
            audit.append(
                AuditEntry(
                    step="prior_techniques_unavailable",
                    detail="Shared store reader failed; continuing without stored prior techniques",
                    metadata=exception_audit(exc),
                )
            )

        def _on_prior_read(status: str, technique_count: int, error_type: str | None) -> None:
            audit.append(
                AuditEntry(
                    step="shared_store_read",
                    detail=f"Shared store technique lookup {status}",
                    metadata={
                        "status": status,
                        "confirmed_technique_count": technique_count,
                        "error_type": error_type,
                        "incident_id": incident.incident_id,
                    },
                )
            )

        prior_techniques = load_prior_confirmed_techniques(
            shared_store=self.shared_store,
            fallback_feedback=self.recorded_feedback,
            incident_id=incident.incident_id,
            on_error=_on_prior_error,
            on_read=_on_prior_read,
        )

        working_events = list(incident.events)
        working_hosts = _clean_str_list(incident.hosts) or ["unknown-host"]
        working_gaps = normalize_gaps(incident.missing_evidence)
        initial_gaps = list(working_gaps)
        working_hints: list[dict[str, Any] | str] = list(incident.ttp_hints)
        working_refs = _clean_str_list(incident.context_refs)

        iterations_used = 0
        stalled = False
        total_added_events = 0
        newly_collected_events: list[dict[str, Any]] = []

        while True:
            decision = evaluate_sufficiency(
                missing_evidence=working_gaps,
                iterations_used=iterations_used,
                max_iterations=self.max_iterations,
                stalled_no_new_evidence=stalled,
            )
            audit.append(
                AuditEntry(
                    step="sufficiency_check",
                    detail=(
                        f"Iteration {iterations_used}/{self.max_iterations}: "
                        f"sufficient={decision.evidence_sufficient}, "
                        f"continue={decision.should_continue_loop}, "
                        f"gaps={len(decision.remaining_gaps)}"
                    ),
                    metadata={
                        "iterations_used": iterations_used,
                        "remaining_gaps": list(decision.remaining_gaps),
                        "declared_uncertainties": list(decision.declared_uncertainties),
                    },
                )
            )

            if not decision.should_continue_loop:
                final_sufficiency = decision
                break

            if self.evidence_fetcher is None:
                stalled = True
                audit.append(
                    AuditEntry(
                        step="evidence_fetch_skipped",
                        detail="No evidence_fetcher configured; cannot gather remaining missing evidence",
                        metadata={"remaining_gaps": list(working_gaps)},
                    )
                )
                continue

            iterations_used += 1
            # Pass copies so a fetcher cannot mutate internal pipeline state.
            try:
                raw_fetched = self.evidence_fetcher.fetch_missing_evidence(
                    incident_id=incident.incident_id,
                    hosts=list(working_hosts),
                    missing_evidence=list(working_gaps),
                    iteration=iterations_used,
                )
                fetched, rejected_fields = _validate_fetch_result(raw_fetched)
            except Exception as exc:  # noqa: BLE001 - evidence retrieval is an external boundary
                error_details = exception_audit(exc)
                final_sufficiency = evaluate_sufficiency(
                    missing_evidence=working_gaps,
                    iterations_used=iterations_used,
                    max_iterations=self.max_iterations,
                    stalled_no_new_evidence=True,
                )
                audit.append(
                    AuditEntry(
                        step="evidence_fetch_error",
                        detail="Adaptive evidence collection failed; remaining gaps stay unresolved",
                        metadata={
                            "iteration": iterations_used,
                            **error_details,
                            "remaining_gaps": list(working_gaps),
                        },
                    )
                )
                audit.append(
                    AuditEntry(
                        step="sufficiency_check",
                        detail="Evidence collection failed; unresolved gaps declared uncertain",
                        metadata={
                            "iterations_used": iterations_used,
                            "remaining_gaps": list(working_gaps),
                            "declared_uncertainties": final_sufficiency.declared_uncertainties,
                        },
                    )
                )
                break

            if rejected_fields:
                audit.append(
                    AuditEntry(
                        step="fetch_result_validation",
                        detail="Invalid evidence fetcher fields were dropped",
                        metadata={"rejected_fields": rejected_fields},
                    )
                )

            existing_ids = {
                eid
                for ev in working_events
                if (eid := extract_event_id(ev)) is not None
            }
            added_count = 0
            for ev in fetched.get("new_events") or []:
                eid = extract_event_id(ev)
                if eid is not None and eid not in existing_ids:
                    working_events.append(ev)
                    newly_collected_events.append(ev)
                    existing_ids.add(eid)
                    added_count += 1
            total_added_events += added_count

            for host in _clean_str_list(fetched.get("pivoted_hosts")):
                if host not in working_hosts:
                    working_hosts.append(host)

            working_hints.extend(fetched.get("ttp_hints") or [])

            for ref in _clean_str_list(fetched.get("context_refs")):
                if ref not in working_refs:
                    working_refs.append(ref)

            invalid_controls = 0
            if isinstance(fetched.get("candidate_controls"), list):
                working_controls, invalid_controls = _valid_controls(fetched["candidate_controls"])

            # Gaps change only when the fetcher says so (never implicitly from new events).
            if "remaining_missing_evidence" in fetched:
                working_gaps = normalize_gaps(fetched["remaining_missing_evidence"])
            elif isinstance(fetched.get("resolved_gaps"), list):
                resolved_set = {
                    g.strip().lower()
                    for g in fetched["resolved_gaps"]
                    if isinstance(g, str) and g.strip()
                }
                working_gaps = [g for g in working_gaps if g.lower() not in resolved_set]
            elif fetched.get("resolved") is True:
                working_gaps = []

            stalled = added_count == 0 and not fetched.get("resolved", False)

            audit.append(
                AuditEntry(
                    step="adaptive_evidence_fetched",
                    detail=f"Fetched {added_count} new event(s) during iteration {iterations_used}",
                    metadata={
                        "iteration": iterations_used,
                        "added_events": added_count,
                        "hosts": list(working_hosts),
                        "remaining_gaps": list(working_gaps),
                        "stalled": stalled,
                        "invalid_controls_dropped": invalid_controls,
                    },
                )
            )

            # Stop immediately on stall when gaps remain so iterations_used stays at the stall count.
            if stalled and working_gaps:
                final_sufficiency = evaluate_sufficiency(
                    missing_evidence=working_gaps,
                    iterations_used=iterations_used,
                    max_iterations=self.max_iterations,
                    stalled_no_new_evidence=True,
                )
                audit.append(
                    AuditEntry(
                        step="sufficiency_check",
                        detail=(
                            f"Iteration {iterations_used}/{self.max_iterations}: "
                            f"sufficient={final_sufficiency.evidence_sufficient}, "
                            f"continue={final_sufficiency.should_continue_loop}, "
                            f"gaps={len(final_sufficiency.remaining_gaps)}"
                        ),
                        metadata={
                            "iterations_used": iterations_used,
                            "remaining_gaps": list(final_sufficiency.remaining_gaps),
                            "declared_uncertainties": list(final_sufficiency.declared_uncertainties),
                        },
                    )
                )
                break

        existing_hint_ids = _hint_technique_ids(working_hints)
        explicit_event_hints = [
            technique_id
            for technique_id in _event_technique_ids(newly_collected_events)
            if technique_id not in existing_hint_ids
        ]
        working_hints.extend(explicit_event_hints)
        if explicit_event_hints:
            audit.append(
                AuditEntry(
                    step="event_technique_hints_merged",
                    detail=(
                        f"Added {len(explicit_event_hints)} newly collected event "
                        "technique hint(s)"
                    ),
                    metadata={"technique_ids": explicit_event_hints},
                )
            )

        profile = build_profile(
            events=working_events,
            ttp_hints=working_hints,
            default_host=working_hosts[0],
            strict_technique_grounding=self.strict_technique_grounding,
            allow_noise_grounding=self.allow_noise_grounding,
        )
        for technique_id in profile.noise_only_techniques:
            uncertainty = (
                f"Technique hint {technique_id} was not used because all supporting "
                "events were flagged as noise."
            )
            if uncertainty not in final_sufficiency.declared_uncertainties:
                final_sufficiency.declared_uncertainties.append(uncertainty)
        audit.append(
            AuditEntry(
                step="apt_profiling_complete",
                detail=(
                    f"Built timeline with {len(profile.timeline)} entry(ies) and "
                    f"{len(profile.ttp_matches)} grounded TTP match(es)"
                ),
                metadata={
                    "timeline_count": len(profile.timeline),
                    "ttp_count": len(profile.ttp_matches),
                    "dropped_ungrounded_ttps": profile.dropped_ungrounded_ttp_count,
                    "dropped_ungrounded_events": profile.dropped_ungrounded_event_count,
                    "duplicate_events": profile.duplicate_event_count,
                    "excluded_noise_support_count": profile.excluded_noise_support_count,
                    "noise_only_techniques": profile.noise_only_techniques,
                },
            )
        )
        clarity_confidence, clarity_components = _clarity_confidence(
            events=working_events,
            timeline_count=len(profile.timeline),
            hints=working_hints,
            ttp_matches=profile.ttp_matches,
            initial_gaps=initial_gaps,
            remaining_gaps=final_sufficiency.remaining_gaps,
        )
        refreshed_summary = _refresh_summary(
            incident.summary,
            total_added_events,
            profile.ttp_matches,
            final_sufficiency.declared_uncertainties,
        )
        audit.append(
            AuditEntry(
                step="clarity_confidence_computed",
                detail=f"Computed clarity confidence {clarity_confidence:.3f}",
                metadata=clarity_components,
            )
        )

        if self.generate_candidate_controls and not working_controls:
            from verdict.perception.control_mapper import map_candidate_controls

            event_hosts = {}
            for event in working_events:
                event_id = extract_event_id(event)
                host = event.get("host")
                if not isinstance(host, str) or not host.strip():
                    agent = event.get("agent")
                    host = agent.get("name") if isinstance(agent, Mapping) else None
                if event_id and isinstance(host, str) and host.strip():
                    event_hosts[event_id] = host

            working_controls = map_candidate_controls(
                profile.ttp_matches,
                working_hosts,
                evidence_sufficient=final_sufficiency.evidence_sufficient,
                event_hosts=event_hosts,
            )
            audit.append(
                AuditEntry(
                    step="candidate_controls_generated",
                    detail=f"Mapped {len(working_controls)} grounded candidate control(s)",
                    metadata={"candidate_control_count": len(working_controls)},
                )
            )

        controls_clear, route_to = decide_route(
            candidate_controls=working_controls,
            evidence_sufficient=final_sufficiency.evidence_sufficient,
            min_clarity_confidence=self.min_clarity_confidence,
            require_all_controls_clear=self.require_all_controls_clear,
        )
        audit.append(
            AuditEntry(
                step="routing_decision",
                detail=f"Routed incident {incident.incident_id} to {route_to} (controls_clear={controls_clear})",
                metadata={
                    "controls_clear": controls_clear,
                    "route_to": route_to,
                    "candidate_control_count": len(working_controls),
                },
            )
        )

        serialized_audit = [
            {
                "timestamp": entry.timestamp or utc_now_iso(),
                "step": entry.step,
                "detail": entry.detail,
                "metadata": entry.metadata,
            }
            for entry in audit
        ]

        output = PerceptionOutput(
            incident_id=incident.incident_id,
            hosts=working_hosts,
            summary=refreshed_summary,
            timeline=profile.timeline,
            ttp_matches=profile.ttp_matches,
            evidence_sufficient=final_sufficiency.evidence_sufficient,
            iterations_used=final_sufficiency.iterations_used,
            max_iterations=final_sufficiency.max_iterations,
            declared_uncertainties=final_sufficiency.declared_uncertainties,
            candidate_controls=working_controls,
            controls_clear=controls_clear,
            route_to=route_to,
            audit_trail=serialized_audit,
            context_refs=working_refs,
            prior_confirmed_techniques=prior_techniques,
            clarity_confidence=clarity_confidence,
            clarity_components=clarity_components,
        )
        self._latest_output = output
        return output

    def apply_feedback(self, feedback: FeedbackRecord) -> FeedbackRecord:
        """Persist analyst or verification feedback into the Shared store, then the local log."""
        try:
            record = submit_feedback(
                feedback=feedback,
                shared_store=self.shared_store,
                feedback_log=self.recorded_feedback,
            )
        except Exception as exc:
            self._record_feedback_audit("failed", feedback, exception_audit(exc))
            raise
        status = "persisted" if self.shared_store is not None else "local_only"
        self._record_feedback_audit(status, feedback, None)
        return record

    def _record_feedback_audit(
        self,
        status: str,
        feedback: FeedbackRecord,
        error_details: dict[str, str] | None,
    ) -> None:
        entry = {
            "step": "feedback_persistence",
            "detail": f"Feedback persistence {status}",
            "metadata": {
                "status": status,
                "incident_id": feedback.incident_id,
                "feedback_type": feedback.feedback_type,
                **(error_details or {"error_type": None, "error_message": None}),
            },
        }
        if self._latest_output is not None:
            self._latest_output.audit_trail.append(
                {"timestamp": utc_now_iso(), **entry}
            )
        else:
            self._pending_feedback_audit.append(entry)