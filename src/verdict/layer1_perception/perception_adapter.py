"""Bridge the preprocessor and bounded evidence collector into the perception pipeline.

The caller supplies scoped incident seeds and the authorized collector. The collector may
use an external planner only when its explicit permission gate is enabled.
"""

from collections.abc import Sequence
from copy import deepcopy

from verdict.common.scrub import exception_audit
from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.query_tools import unpack_payload
from verdict.layer1_perception.strict_query_guard import normalize_time
from verdict.perception.schemas import (
    CandidateControl,
    PerceptionOutput,
    SharedStoreUpdater,
    utc_now_iso,
)


def normalize_rows(rows):
    """Preserve canonical DB IDs; reuse team rules without dropping raw evidence."""
    from verdict.layer1_perception import preprocessor

    field_map = preprocessor.load_field_map()
    normalized = []
    for row in rows:
        if row['source'] != 'wazuh':
            raise QueryGuardError('Unsupported source for adaptive perception')
        payload = unpack_payload(row['payload'])
        ev = preprocessor.normalize(payload, field_map)
        ev.event_id = row['event_id']
        ev.raw_ref = row['event_id']
        # The storage record is authoritative for identity and time.
        ev.host = row['host']
        ev.ts = normalize_time(row['timestamp'])
        normalized.append(ev)
    preprocessor.apply_safety_override(normalized)
    preprocessor.apply_noise_rules(normalized, preprocessor.load_noise_rules())
    return normalized


def pipeline_event(ev):
    """Map Farah's actual record to Carol's schema, not a second normalizer."""
    entry = ev.to_dict()
    entry.update(
        timestamp=ev.ts,
        source=ev.source_type,
        description=ev.rule_description or ev.event_kind,
        technique_ids=list(ev.mitre_ids or []),
        is_benign_noise=bool(ev.is_noise),
    )
    return entry


class PerceptionFetcher:
    """One collector for one incident; persistent budgets and canonical IDs.

    assessor is an optional trusted callback. It receives copies of open gap
    names and normalized evidence, returns {exact_gap: [new_event_id, ...]}.
    Only explicit evidence-backed decisions from that trusted callback close
    gaps. An LLM omission is not such a decision. The default closes nothing.
    """

    def __init__(self, collector, *, assessor=None, reassessor=None, local_reviewer=None):
        self.collector = collector
        self.assessor = reassessor if reassessor is not None else assessor
        self.reassessor = reassessor
        self.local_reviewer = local_reviewer
        self.initial_review = {}
        self.events = {
            ev.event_id: pipeline_event(ev)
            for ev in normalize_rows(collector.initial_evidence.values())
        }
        self.history = []

    def review_local(self, gaps):
        if self.local_reviewer is None:
            return {}
        rows = {**self.collector.initial_evidence, **self.collector.retrieved_evidence}
        # Only evidence actually admitted to the incident can support a review.
        try:
            return self.local_reviewer.review(gaps, [rows[eid] for eid in self.events])
        except (TypeError, ValueError, KeyError, AttributeError) as exc:
            error_details = exception_audit(exc)
            return {gap: {'status': 'review_error', 'evidence_ids': [],
                          **error_details} for gap in gaps}

    @staticmethod
    def local_resolutions(review):
        return {gap: decision['evidence_ids'] for gap, decision in review.items()
                if decision['status'] == 'field_request_satisfied' and decision['evidence_ids']}

    def fetch_missing_evidence(self, incident_id, hosts, missing_evidence, iteration):
        result = self.collector.collect_raw(incident_id, hosts, missing_evidence, iteration)
        new_events = []
        # Use known raw context when normalizing the newly retrieved records.
        # Do not rewrite events already delivered to Carol's append-only loop.
        all_rows = {**self.collector.initial_evidence, **self.collector.retrieved_evidence}
        eligible = set(self.events) | {row['event_id'] for row in result['raw_events']}
        normalized = normalize_rows(row for eid, row in all_rows.items() if eid in eligible)
        new_ids = {row['event_id'] for row in result['raw_events']}
        for ev in normalized:
            if ev.event_id in new_ids and ev.event_id not in self.events:
                entry = pipeline_event(ev)
                self.events[ev.event_id] = entry
                new_events.append(entry)
        delivered_ids = {ev['event_id'] for ev in new_events}
        gaps = list(result['remaining_missing_evidence'])
        resolved = {}
        assessor_error = None
        assessor_error_message = None
        if self.assessor is not None and delivered_ids:
            try:
                decisions = self.assessor(deepcopy(gaps), deepcopy(list(self.events.values())),
                                          frozenset(delivered_ids))
                if isinstance(decisions, dict):
                    for gap, refs in decisions.items():
                        if (gap in gaps and isinstance(refs, list) and refs
                                and all(isinstance(ref, str) and ref in self.events for ref in refs)
                                and delivered_ids.intersection(refs)):
                            resolved[gap] = list(dict.fromkeys(refs))
            except Exception as exc:  # noqa: BLE001 - fail closed at trusted reviewer boundary
                # An unavailable reviewer cannot imply evidence sufficiency.
                error_details = exception_audit(exc)
                assessor_error = error_details["error_type"]
                assessor_error_message = error_details["error_message"]
        local_review = self.review_local(gaps)
        resolved.update(self.local_resolutions(local_review))
        remaining = [gap for gap in gaps if gap not in resolved]
        self.history.append({
            'iteration': iteration,
            'query_audit': deepcopy(result['audit']),
            'pivot_candidates': deepcopy(result['pivot_candidates']),
            'refinement_reports': deepcopy(result['refinement_reports']),
            'planner_usage': dict(result['planner_usage']),
            'resolved_gap_evidence': resolved,
            'local_field_review': local_review,
            'assessor_error': assessor_error,
            'assessor_error_message': assessor_error_message,
            'new_event_ids': sorted(delivered_ids),
            'budgets': {k: v for k, v in result.items() if k.startswith('remaining_') and type(v) is int},
        })
        return {
            'new_events': new_events,
            'pivoted_hosts': result['pivoted_hosts'],
            'remaining_missing_evidence': remaining,
            'resolved_gaps': list(resolved),
        }


def run_perception(
    fetcher: PerceptionFetcher,
    *,
    summary: str,
    missing_evidence: list[str],
    ttp_hints: Sequence[dict[str, object] | str] = (),
    context_refs: Sequence[str] = (),
    max_iterations: int = 3,
    shared_store: SharedStoreUpdater | None = None,
    candidate_controls: list[CandidateControl] | None = None,
    generate_candidate_controls: bool = False,
    allow_noise_grounding: bool = False,
) -> PerceptionOutput:
    """Run bounded perception while keeping noise excluded from TTP support by default."""
    from verdict.perception.pipeline import EnrichedIncidentInput, PerceptionPipeline

    fetcher.initial_review = fetcher.review_local(missing_evidence)
    initial_resolved = fetcher.local_resolutions(fetcher.initial_review)
    initial = EnrichedIncidentInput(
        incident_id=fetcher.collector.incident_id,
        hosts=sorted(fetcher.collector.active_hosts),
        summary=summary,
        events=deepcopy(list(fetcher.events.values())),
        ttp_hints=list(ttp_hints),
        missing_evidence=[gap for gap in missing_evidence if gap not in initial_resolved],
        context_refs=list(context_refs),
        candidate_controls=list(candidate_controls or []),
    )
    output = PerceptionPipeline(max_iterations=max_iterations, evidence_fetcher=fetcher,
                                shared_store=shared_store, strict_technique_grounding=True,
                                allow_noise_grounding=allow_noise_grounding,
                                generate_candidate_controls=generate_candidate_controls).run(initial)
    output.audit_trail.append({
        'timestamp': utc_now_iso(), 'step': 'nona_collection_audit',
        'detail': 'Bounded Task #6 collection with canonical evidence IDs',
        'metadata': {'iterations': deepcopy(fetcher.history),
                     'initial_field_review': deepcopy(fetcher.initial_review),
                     'initial_resolved_gap_evidence': initial_resolved},
    })
    return output
