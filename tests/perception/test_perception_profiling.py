"""
Comprehensive tests for Verdict Layer 1 (Perception) completion (v2, matches the revised code:
extract_event_id in schemas, strict grounding, require_all_controls_clear, prior_confirmed_techniques,
resolved_gaps, early threshold validation).

Run (PowerShell, from repo root):
    $env:PYTHONPATH = "src"
    python -m pytest tests/perception/test_perception_profiling_optimal.py -v -rx

Sections
  1. schemas        - timestamps, event-id extraction, validation, dataclass contracts
  2. sufficiency    - bounded-loop decision matrix
  3. router         - layer_3 vs layer_2 routing, options, feedback submission, prior techniques
  4. apt_profiler   - timeline ordering, grounding (loose + strict), noise flag, anti-hallucination
  5. pipeline       - loop bounding, uncertainty declaration, gap protocols, audit, handoff
  6. feedback       - persistence + cross-run reuse through a Shared-store reader
  7. scenarios      - CALDERA(+GHOSTS noise), OTRF APT29, DAPT 2020
  8. scale          - thousands of events, determinism, no quadratic blowups
  9. regressions    - tests for previously-known defects (NaN confidence, hint merging, host dedup,
                      prior-technique filtering, reader failure, control validation, feedback atomicity).
"""
from __future__ import annotations

import dataclasses
import itertools
import json
import random
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from verdict.perception.apt_profiler import DEFAULT_TECHNIQUE_METADATA, build_profile
from verdict.perception.pipeline import EnrichedIncidentInput, PerceptionPipeline
from verdict.perception.router import (
    decide_route,
    filter_clear_controls,
    load_prior_confirmed_techniques,
    submit_feedback,
    validate_clarity_threshold,
)
from verdict.perception.schemas import (
    AuditEntry,
    CandidateControl,
    FeedbackRecord,
    PerceptionOutput,
    SufficiencyResult,
    TimelineEntry,
    TTPMatch,
    extract_event_id,
    parse_timestamp,
    utc_now_iso,
)
from verdict.perception.sufficiency import evaluate_sufficiency, normalize_gaps

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
T0 = datetime(2026, 11, 30, 10, 0, 0, tzinfo=UTC)
_UNSET = object()


def at(seconds: int) -> str:
    """ISO-8601 UTC timestamp `seconds` after T0."""
    return (T0 + timedelta(seconds=seconds)).isoformat()


def ev(event_id: str, ts: str, host: str = "win1", technique: str | None = None,
       source: str = "sysmon", desc: str | None = None, **extra: Any) -> dict[str, Any]:
    e: dict[str, Any] = {
        "event_id": event_id,
        "timestamp": ts,
        "host": host,
        "source": source,
        "description": desc or f"event {event_id}",
    }
    if technique:
        e["technique_id"] = technique
    e.update(extra)
    return e


def ctl(cid: str = "C-1", host: str = "win1", clear: bool = True, conf: float = 0.9) -> CandidateControl:
    return CandidateControl(control_id=cid, name=f"control {cid}", target_host=host,
                            rationale="test rationale", clear_to_apply=clear, confidence=conf)


def make_incident(events: list[Any], *, incident_id: str = "inc-1", hosts: Any = _UNSET,
                  hints: list[Any] | None = None, gaps: list[str] | None = None,
                  controls: list[CandidateControl] | None = None, refs: list[str] | None = None,
                  summary: str = "test incident") -> EnrichedIncidentInput:
    return EnrichedIncidentInput(
        incident_id=incident_id,
        hosts=["win1"] if hosts is _UNSET else hosts,
        summary=summary,
        events=events,
        ttp_hints=hints or [],
        missing_evidence=gaps or [],
        candidate_controls=controls or [],
        context_refs=refs or [],
    )


class StubFetcher:
    """EvidenceFetcher stub. `script` is a list of per-iteration responses or a callable
    (iteration, hosts, missing) -> dict. Records every call for assertions."""

    def __init__(self, script: list[Any] | Callable[..., Any]) -> None:
        self.script = script
        self.calls: list[dict[str, Any]] = []

    def fetch_missing_evidence(self, incident_id: str, hosts: list[str],
                               missing_evidence: list[str], iteration: int) -> Any:
        self.calls.append({"incident_id": incident_id, "hosts": list(hosts),
                           "missing": list(missing_evidence), "iteration": iteration})
        if callable(self.script):
            return self.script(iteration, list(hosts), list(missing_evidence))
        idx = iteration - 1
        return self.script[idx] if idx < len(self.script) else {}


def test_pipeline_fetcher_exception_is_fail_closed() -> None:
    class BrokenFetcher:
        def fetch_missing_evidence(self, **_kwargs):
            raise RuntimeError("collector unavailable")

    output = PerceptionPipeline(
        max_iterations=3,
        evidence_fetcher=BrokenFetcher(),
    ).run(make_incident([], gaps=["Need corroborating evidence"]))

    assert output.evidence_sufficient is False
    assert output.iterations_used == 1
    assert output.route_to == "layer_2"
    assert any(
        entry["step"] == "evidence_fetch_error"
        and entry["metadata"]["error_type"] == "RuntimeError"
        for entry in output.audit_trail
    )


@pytest.mark.parametrize("invalid_result", [None, "not-a-mapping"])
def test_pipeline_non_mapping_fetch_results_fail_closed(invalid_result) -> None:
    output = PerceptionPipeline(
        evidence_fetcher=StubFetcher([invalid_result]),
    ).run(make_incident([ev("initial", at(0))], gaps=["Need corroborating evidence"]))

    failure = next(
        entry for entry in output.audit_trail if entry["step"] == "evidence_fetch_error"
    )
    assert output.evidence_sufficient is False
    assert failure["metadata"]["error_type"] == "TypeError"
    assert output.declared_uncertainties


def test_pipeline_drops_wrong_typed_fetch_fields_and_audits_counts() -> None:
    output = PerceptionPipeline(
        evidence_fetcher=StubFetcher(
            [
                {
                    "new_events": [ev("valid", at(1)), "not-an-event"],
                    "remaining_missing_evidence": "not-a-list",
                }
            ]
        ),
    ).run(make_incident([ev("initial", at(0))], gaps=["Need corroborating evidence"]))

    validation = next(
        entry for entry in output.audit_trail
        if entry["step"] == "fetch_result_validation"
    )
    assert validation["metadata"]["rejected_fields"] == {
        "new_events": 1,
        "remaining_missing_evidence": 1,
    }
    assert [entry.event_ids[0] for entry in output.timeline] == ["initial", "valid"]
    assert output.evidence_sufficient is False


def endless_new_events(i: int, hosts: list[str], missing: list[str]) -> dict[str, Any]:
    """Always returns a fresh event but never resolves any gap (exercises the hard limit)."""
    return {"new_events": [ev(f"loop-{i}", at(60 * i), host=hosts[0])],
            "remaining_missing_evidence": missing}


def resolve_one(i: int, hosts: list[str], missing: list[str]) -> dict[str, Any]:
    return {"new_events": [ev(f"r-{i}", at(i))], "remaining_missing_evidence": missing[1:]}


def confirmed_techniques(records: list[FeedbackRecord]) -> list[str]:
    """Reference Shared-store reader logic: only analyst true_positive verdicts confirm techniques."""
    seen: list[str] = []
    for r in records:
        if r.feedback_type == "analyst_review" and r.verdict == "true_positive":
            seen += [t for t in r.confirmed_techniques if t not in seen]
    return seen


def approved_controls(records: list[FeedbackRecord]) -> list[str]:
    approved: list[str] = []
    for r in records:
        if r.feedback_type == "analyst_review":
            approved += [c for c in r.approved_controls if c not in approved]
        elif r.feedback_type == "verification" and r.verdict == "rolled_back":
            approved = [c for c in approved if c not in r.approved_controls]
    return approved


@dataclass
class WriteOnlyStore:
    """Implements only SharedStoreUpdater (no reader)."""
    records: list[FeedbackRecord] = field(default_factory=list)

    def record_feedback(self, feedback: FeedbackRecord) -> None:
        self.records.append(feedback)


@dataclass
class ReaderStore(WriteOnlyStore):
    """Implements SharedStoreUpdater + SharedStoreReader (global view across incidents)."""
    reader_calls: list[str | None] = field(default_factory=list)

    def get_confirmed_techniques(self, incident_id: str | None = None) -> list[str]:
        self.reader_calls.append(incident_id)
        return confirmed_techniques(self.records)


def steps(out: PerceptionOutput) -> list[str]:
    return [a["step"] for a in out.audit_trail]


# --------------------------------------------------------------------------- #
# 1. schemas
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("value", [
    "2026-11-30T10:00:00Z",
    "2026-11-30T10:00:00z",
    " 2026-11-30T10:00:00Z ",
    "2026-11-30T12:00:00+02:00",
    "2026-11-30T10:00:00+0000",             # Wazuh-style compact offset
    "2026-11-30T05:00:00-0500",
    "2026-11-30T10:00:00",                  # naive -> assumed UTC
    datetime(2026, 11, 30, 5, 0, tzinfo=timezone(timedelta(hours=-5))),
    datetime(2026, 11, 30, 10, 0),          # naive datetime
])
def test_parse_timestamp_normalizes_to_one_utc_instant(value: Any) -> None:
    dt = parse_timestamp(value)
    assert dt == datetime(2026, 11, 30, 10, 0, tzinfo=UTC)
    assert dt.utcoffset() == timedelta(0)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="single-digit fractional seconds need 3.11+")
def test_parse_timestamp_fractional_seconds_python311() -> None:
    assert parse_timestamp("2026-11-30T10:00:00.5Z").utcoffset() == timedelta(0)


@pytest.mark.parametrize("value", [None, 1700000000, 12.5, b"2026-11-30"])
def test_parse_timestamp_rejects_unsupported_types(value: Any) -> None:
    with pytest.raises(TypeError):
        parse_timestamp(value)


@pytest.mark.parametrize("value", ["", "   ", "not-a-time", "2026-13-45T99:00:00Z"])
def test_parse_timestamp_rejects_garbage_strings(value: str) -> None:
    with pytest.raises(ValueError):
        parse_timestamp(value)


def test_utc_now_iso_is_timezone_aware_utc() -> None:
    assert parse_timestamp(utc_now_iso()).utcoffset() == timedelta(0)
    assert AuditEntry(step="s", detail="d").timestamp


@pytest.mark.parametrize("event,expected", [
    ({"event_id": "  a  "}, "a"),
    ({"id": "b"}, "b"),
    ({"_id": "c"}, "c"),
    ({"event_id": "a", "id": "b"}, "a"),                  # key priority
    ({"event_id": 42, "id": "fallback"}, "fallback"),     # non-str skipped, next key used
    ({"event_id": "   ", "id": "b"}, "b"),                # blank skipped
    ({"event_id": 42}, None),
    ({"event_id": ""}, None),
    ({}, None),
    ("not-a-dict", None),
    (None, None),
    (["event_id"], None),
])
def test_extract_event_id(event: Any, expected: str | None) -> None:
    assert extract_event_id(event) == expected


@pytest.mark.parametrize("bad", [-0.01, 1.01, float("nan"), float("inf"), float("-inf"), True, "0.5", None])
def test_confidence_validation_in_ttpmatch_and_control(bad: Any) -> None:
    with pytest.raises(ValueError):
        TTPMatch(technique_id="T1059", technique_name="x", supporting_event_ids=["e"], confidence=bad)
    with pytest.raises(ValueError):
        ctl(conf=bad)


@pytest.mark.parametrize("ok", [0, 1, 0.0, 0.5, 1.0])
def test_confidence_boundaries_inclusive_and_coerced_to_float(ok: float) -> None:
    for obj in (TTPMatch("T1059", "x", ["e"], confidence=ok), ctl(conf=ok)):
        assert obj.confidence == ok and type(obj.confidence) is float


def test_frozen_dataclasses_are_immutable_and_defaults_not_shared() -> None:
    entry = TimelineEntry(timestamp=T0, host="h", description="d")
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.host = "other"  # type: ignore[misc]
    other = TimelineEntry(timestamp=T0, host="h", description="d")
    assert entry.event_ids is not other.event_ids
    assert entry.is_benign_noise is False
    r1, r2 = SufficiencyResult(True, 0, 3, False), SufficiencyResult(True, 0, 3, False)
    assert r1.remaining_gaps is not r2.remaining_gaps


def test_feedback_record_defaults() -> None:
    fb = FeedbackRecord(incident_id="i", feedback_type="analyst_review", verdict="true_positive", notes="n")
    assert fb.reviewer == "soc_analyst"
    assert fb.confirmed_techniques == [] and fb.approved_controls == []
    assert parse_timestamp(fb.timestamp).utcoffset() == timedelta(0)


# --------------------------------------------------------------------------- #
# 2. sufficiency
# --------------------------------------------------------------------------- #
def test_normalize_gaps_dedupes_case_insensitively_and_drops_junk() -> None:
    assert normalize_gaps(None) == []
    assert normalize_gaps([]) == []
    assert normalize_gaps(["  Gap A ", "gap a", "GAP A", "", "   ", "Gap B", 7, None]) == ["Gap A", "Gap B"]  # type: ignore[list-item]


@pytest.mark.parametrize("gaps,used,max_it,stalled,exp_suff,exp_cont,exp_limit,exp_unc", [
    ([], 0, 3, False, True, False, False, 0),
    ([], 3, 3, False, True, False, None, 0),       # limit flag on a sufficient result is not asserted
    ([], 0, 3, True, True, False, False, 0),       # stalled is irrelevant with no gaps
    (["a"], 0, 3, False, False, True, False, 0),
    (["a"], 2, 3, False, False, True, False, 0),
    (["a"], 3, 3, False, False, False, True, 1),
    (["a"], 5, 3, False, False, False, True, 1),   # over the limit still stops
    (["a"], 0, 0, False, False, False, True, 1),   # max_iterations=0 never loops
    (["a"], 1, 3, True, False, False, False, 1),   # stalled stops early
    (["a", "A", " a "], 3, 3, False, False, False, True, 1),
    (["a", "b", "c"], 3, 3, False, False, False, True, 3),
])
def test_evaluate_sufficiency_matrix(gaps, used, max_it, stalled, exp_suff, exp_cont, exp_limit, exp_unc) -> None:
    res = evaluate_sufficiency(gaps, used, max_it, stalled)
    assert res.evidence_sufficient is exp_suff
    assert res.should_continue_loop is exp_cont
    if exp_limit is not None:
        assert res.limit_reached is exp_limit
    assert len(res.declared_uncertainties) == exp_unc
    # Contract: uncertainty is declared iff insufficient AND loop stopped.
    assert bool(res.declared_uncertainties) == (not res.evidence_sufficient and not res.should_continue_loop)


def test_uncertainty_messages_name_reason_and_gap() -> None:
    limit = evaluate_sufficiency(["Need DC logs"], 2, 2)
    assert "2/2" in limit.declared_uncertainties[0] and "Need DC logs" in limit.declared_uncertainties[0]
    stalled = evaluate_sufficiency(["Need DC logs"], 1, 5, stalled_no_new_evidence=True)
    assert "stalled" in stalled.declared_uncertainties[0] and "Need DC logs" in stalled.declared_uncertainties[0]


def test_sufficiency_rejects_negative_inputs() -> None:
    with pytest.raises(ValueError):
        evaluate_sufficiency(["a"], 0, -1)
    with pytest.raises(ValueError):
        evaluate_sufficiency(["a"], -1, 3)


# --------------------------------------------------------------------------- #
# 3. router
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("bad", [-0.1, 1.1, float("nan"), float("inf"), float("-inf"), True, "0.7", None])
def test_validate_clarity_threshold_rejects_invalid(bad: Any) -> None:
    with pytest.raises(ValueError):
        validate_clarity_threshold(bad)
    with pytest.raises(ValueError):
        decide_route([ctl()], True, bad)
    with pytest.raises(ValueError):
        filter_clear_controls([ctl()], bad)


@pytest.mark.parametrize("ok", [0, 1, 0.0, 0.7, 1.0])
def test_validate_clarity_threshold_accepts_and_floats(ok: float) -> None:
    assert validate_clarity_threshold(ok) == float(ok)


@pytest.mark.parametrize("controls,sufficient,threshold,expected", [
    ([ctl(conf=0.9)], True, 0.7, (True, "layer_3")),
    ([ctl(conf=0.7)], True, 0.7, (True, "layer_3")),            # boundary inclusive
    ([ctl(conf=0.69)], True, 0.7, (False, "layer_2")),
    ([ctl(clear=False, conf=1.0)], True, 0.7, (False, "layer_2")),
    ([], True, 0.7, (False, "layer_2")),
    ([ctl(conf=0.99)], False, 0.7, (False, "layer_2")),
    ([ctl(conf=0.9)], True, 0.95, (False, "layer_2")),
    ([ctl(conf=0.0)], True, 0.0, (True, "layer_3")),
    ([ctl(conf=1.0)], True, 1.0, (True, "layer_3")),
    ([ctl("a", clear=False, conf=0.2), ctl("b", conf=0.95)], True, 0.7, (True, "layer_3")),  # default: any clear
])
def test_decide_route_matrix(controls, sufficient, threshold, expected) -> None:
    assert decide_route(controls, sufficient, threshold) == expected


@pytest.mark.parametrize("controls,expected", [
    ([ctl("a"), ctl("b")], (True, "layer_3")),
    ([ctl("a"), ctl("b", clear=False)], (False, "layer_2")),
    ([ctl("a"), ctl("b", conf=0.3)], (False, "layer_2")),       # flagged clear but below threshold
    ([], (False, "layer_2")),
])
def test_decide_route_require_all_controls_clear(controls, expected) -> None:
    assert decide_route(controls, True, require_all_controls_clear=True) == expected
    assert decide_route(controls, False, require_all_controls_clear=True) == (False, "layer_2")


def test_filter_clear_controls_preserves_order_and_applies_threshold() -> None:
    controls = [ctl("a", conf=0.9), ctl("b", clear=False), ctl("c", conf=0.5), ctl("d", conf=0.7)]
    assert [c.control_id for c in filter_clear_controls(controls)] == ["a", "d"]
    assert [c.control_id for c in filter_clear_controls(controls, 0.0)] == ["a", "c", "d"]
    assert filter_clear_controls([]) == []


@pytest.mark.parametrize("incident_id,verdict", [("", "tp"), ("   ", "tp"), ("inc", ""), ("inc", "  ")])
def test_submit_feedback_rejects_blank_fields_without_side_effects(incident_id: str, verdict: str) -> None:
    store, log = WriteOnlyStore(), []
    with pytest.raises(ValueError):
        submit_feedback(FeedbackRecord(incident_id, "analyst_review", verdict, "n"), store, log)
    assert store.records == [] and log == []


def test_submit_feedback_works_without_store_or_log_and_returns_same_record() -> None:
    fb = FeedbackRecord("inc", "verification", "applied_ok", "n")
    assert submit_feedback(fb) is fb


def test_submit_feedback_propagates_store_failure() -> None:
    class Boom:
        def record_feedback(self, feedback: FeedbackRecord) -> None:
            raise RuntimeError("db down")

    with pytest.raises(RuntimeError):
        submit_feedback(FeedbackRecord("inc", "analyst_review", "tp", "n"), Boom())


# load_prior_confirmed_techniques ------------------------------------------------
def test_load_prior_without_any_source_is_empty() -> None:
    assert load_prior_confirmed_techniques(None) == []
    assert load_prior_confirmed_techniques(WriteOnlyStore(), [], "inc") == []


def test_load_prior_reader_is_normalized_deduped_and_receives_incident_id() -> None:
    class R:
        def __init__(self) -> None:
            self.calls: list[Any] = []

        def get_confirmed_techniques(self, incident_id: str | None = None) -> list[Any]:
            self.calls.append(incident_id)
            return [" t1059 ", "T1059", "t1003.001", 5, "", None, "   "]

    r = R()
    assert load_prior_confirmed_techniques(r, None, "inc-9") == ["T1059", "T1003.001"]
    assert r.calls == ["inc-9"]


def test_load_prior_fallback_log_is_scoped_to_incident_unless_none() -> None:
    log = [FeedbackRecord("a", "analyst_review", "true_positive", "n", confirmed_techniques=["t1059", "T1059"]),
           FeedbackRecord("b", "analyst_review", "true_positive", "n", confirmed_techniques=["T1003"])]
    assert load_prior_confirmed_techniques(None, log, "a") == ["T1059"]
    assert load_prior_confirmed_techniques(None, log, "zzz") == []
    assert load_prior_confirmed_techniques(None, log, None) == ["T1059", "T1003"]


def test_load_prior_merges_reader_then_fallback_without_duplicates() -> None:
    store = ReaderStore(records=[FeedbackRecord("x", "analyst_review", "true_positive", "n",
                                                confirmed_techniques=["T1003"])])
    log = [FeedbackRecord("a", "analyst_review", "true_positive", "n", confirmed_techniques=["t1003", "T1059"])]
    assert load_prior_confirmed_techniques(store, log, "a") == ["T1003", "T1059"]


# --------------------------------------------------------------------------- #
# 4. apt_profiler
# --------------------------------------------------------------------------- #
def test_timeline_sorted_across_mixed_timezones_and_input_types() -> None:
    events = [
        ev("a", "2026-11-30T11:00:00+02:00"),                                   # 09:00Z
        ev("b", "2026-11-30T10:00:00Z"),                                        # 10:00Z
        ev("c", "2026-11-30T09:30:00"),                                         # naive -> 09:30Z
        ev("d", datetime(2026, 11, 30, 5, 15, tzinfo=timezone(timedelta(hours=-5)))),  # 10:15Z
        ev("e", "2026-11-30T10:30:00+0000"),                                    # compact offset
    ]
    tl = build_profile(events).timeline
    assert [e.event_ids for e in tl] == [["a"], ["c"], ["b"], ["d"], ["e"]]
    assert all(e.timestamp.utcoffset() == timedelta(0) for e in tl)
    assert all(x.timestamp <= y.timestamp for x, y in itertools.pairwise(tl))


def test_equal_timestamps_break_ties_by_event_id_deterministically() -> None:
    events = [ev("z", at(5)), ev("a", at(5)), ev("m", at(5))]
    assert [e.event_ids[0] for e in build_profile(events).timeline] == ["a", "m", "z"]
    assert [e.event_ids[0] for e in build_profile(list(reversed(events))).timeline] == ["a", "m", "z"]


def test_alternate_timestamp_keys_and_none_values() -> None:
    events = [
        {"event_id": "a", "@timestamp": at(30)},
        {"event_id": "b", "timestamp": None, "event_time": at(10)},
        {"event_id": "c", "created_at": at(20)},
    ]
    r = build_profile(events)
    assert [e.event_ids[0] for e in r.timeline] == ["b", "c", "a"]
    assert r.timeline[0].description == "Observed security telemetry event"


def test_invalid_events_are_dropped_and_counted() -> None:
    events = [
        ev("ok", at(1)),
        {"event_id": "no-ts"},                           # missing timestamp
        ev("bad-ts", "not-a-time"),                      # unparseable timestamp
        "string-event",                                  # not a dict
        {"timestamp": at(2)},                            # missing id
        {"event_id": 42, "timestamp": at(3)},            # non-string id, no fallback key
        {"event_id": "epoch", "timestamp": 1700000000},  # epoch int unsupported
    ]
    r = build_profile(events)
    assert [e.event_ids for e in r.timeline] == [["ok"]]
    assert r.dropped_ungrounded_event_count == 6
    assert r.duplicate_event_count == 0


def test_numeric_event_id_falls_back_to_string_id_key() -> None:
    r = build_profile([{"event_id": 4624, "id": "rec-1", "timestamp": at(1)}])
    assert [e.event_ids for e in r.timeline] == [["rec-1"]]


def test_duplicate_event_ids_first_wins_and_are_counted_separately() -> None:
    events = [ev("dup", at(10), desc="first"), ev("dup", at(1), desc="second"), ev(" dup ", at(2), desc="third")]
    r = build_profile(events)
    assert len(r.timeline) == 1 and r.timeline[0].description == "first"
    assert r.duplicate_event_count == 2
    assert r.dropped_ungrounded_event_count == 0


def test_host_and_description_extraction_including_nested_wazuh_shapes() -> None:
    events = [
        {"event_id": "h1", "timestamp": at(1), "host": "  ", "agent_name": "agent-x", "description": "d1"},
        {"event_id": "h2", "timestamp": at(2), "agent": {"name": " wazuh-7 "}, "rule": {"description": "Rule desc"}},
        {"event_id": "h3", "timestamp": at(3), "source": "suricata"},
        {"event_id": "h4", "timestamp": at(4), "hostname": "hn", "message": "m", "description": "wins"},
    ]
    by_id = {e.event_ids[0]: e for e in build_profile(events, default_host="fallback-host").timeline}
    assert by_id["h1"].host == "agent-x"
    assert (by_id["h2"].host, by_id["h2"].description) == ("wazuh-7", "Rule desc")
    assert (by_id["h3"].host, by_id["h3"].description) == ("fallback-host", "Observed suricata telemetry event")
    assert (by_id["h4"].host, by_id["h4"].description) == ("hn", "wins")
    assert by_id["h3"].source == "suricata"


def test_benign_noise_flag_is_only_set_for_literal_true() -> None:
    events = [ev("n1", at(1), is_noise=True), ev("n2", at(2), is_benign=True),
              ev("n3", at(3), is_noise="yes"), ev("a1", at(4))]
    flags = {e.event_ids[0]: e.is_benign_noise for e in build_profile(events).timeline}
    assert flags == {"n1": True, "n2": True, "n3": False, "a1": False}


def test_event_tags_never_create_ttps_without_hints() -> None:
    r = build_profile([ev("e1", at(1), technique="T1059.001")])
    assert r.ttp_matches == []
    assert r.timeline[0].technique_id == "T1059.001"


def test_fabricated_event_ids_are_stripped_real_ones_kept() -> None:
    r = build_profile([ev("e1", at(1), technique="T1059.001")],
                      [{"technique_id": "T1059.001", "supporting_event_ids": ["e1", "ghost-1", "ghost-2"]}])
    assert r.ttp_matches[0].supporting_event_ids == ["e1"]
    assert r.dropped_ungrounded_event_count == 2
    assert r.dropped_ungrounded_ttp_count == 0


def test_ttp_with_only_fabricated_or_no_support_is_dropped_never_invented() -> None:
    r = build_profile([ev("e1", at(1))], [
        {"technique_id": "T1003.001", "supporting_event_ids": ["ghost"]},
        {"technique_id": "T1021.001", "supporting_event_ids": []},
        "T1041",
    ])
    assert r.ttp_matches == []
    assert r.dropped_ungrounded_ttp_count == 3


def test_dict_hint_falls_back_to_tagged_events_and_supports_aliases() -> None:
    events = [ev("e1", at(1), technique="T1059"), ev("e2", at(2), technique="T1059")]
    m = build_profile(events, [{"id": "t1059", "name": "Custom", "tactic": "Execution"}]).ttp_matches[0]
    assert (m.technique_id, m.technique_name, m.tactic) == ("T1059", "Custom", "Execution")
    assert m.supporting_event_ids == ["e1", "e2"]
    r2 = build_profile(events, [{"technique_id": "T1059", "event_ids": ["e2"]}])
    assert r2.ttp_matches[0].supporting_event_ids == ["e2"]


def test_string_supporting_ids_are_rejected_not_split_into_characters() -> None:
    tagged = [ev("e1", at(1), technique="T1059")]
    r = build_profile(tagged, [{"technique_id": "T1059", "supporting_event_ids": "e1"}])
    assert r.dropped_ungrounded_event_count == 1
    assert r.ttp_matches[0].supporting_event_ids == ["e1"]          # falls back to tagged events
    untagged = build_profile([ev("e1", at(1))], [{"technique_id": "T1059", "supporting_event_ids": "e1"}])
    assert untagged.ttp_matches == [] and untagged.dropped_ungrounded_ttp_count == 1


def test_non_string_support_entries_are_counted_and_skipped() -> None:
    r = build_profile([ev("e1", at(1))], [{"technique_id": "T1059", "supporting_event_ids": ["e1", 5, ""]}])
    assert r.ttp_matches[0].supporting_event_ids == ["e1"]
    assert r.dropped_ungrounded_event_count == 2


def test_string_hint_uses_default_metadata_and_confidence() -> None:
    m = build_profile([ev("e1", at(1), technique="T1003.001")], ["t1003.001"]).ttp_matches[0]
    assert (m.technique_name, m.tactic) == DEFAULT_TECHNIQUE_METADATA["T1003.001"]
    assert m.confidence == 0.65


def test_unknown_technique_name_falls_back_to_id_and_none_tactic() -> None:
    m = build_profile([ev("e1", at(1), technique="T9999")], ["T9999"]).ttp_matches[0]
    assert (m.technique_name, m.tactic) == ("T9999", None)


def test_supporting_ids_deduped_order_preserved() -> None:
    events = [ev("a", at(1)), ev("b", at(2))]
    m = build_profile(events, [{"technique_id": "T1059", "supporting_event_ids": ["b", "a", "b"]}]).ttp_matches[0]
    assert m.supporting_event_ids == ["b", "a"]


def test_duplicate_technique_hints_are_merged_not_dropped() -> None:
    events = [ev("e1", at(1), technique="T1059")]
    r = build_profile(events, ["T1059", "t1059", {"technique_id": "T1059", "supporting_event_ids": ["e1"]}])
    assert len(r.ttp_matches) == 1
    assert r.ttp_matches[0].supporting_event_ids == ["e1"]
    assert r.dropped_ungrounded_ttp_count == 0


def test_merged_hints_take_first_metadata_and_max_confidence() -> None:
    events = [ev("e1", at(1)), ev("e2", at(2))]
    r = build_profile(events, [
        {"technique_id": "T1059", "name": "First Name", "confidence": 0.5, "supporting_event_ids": ["e1"]},
        {"technique_id": "T1059", "name": "Second Name", "confidence": 0.9, "supporting_event_ids": ["e2", "e1"]},
    ])
    m = r.ttp_matches[0]
    assert (m.technique_name, m.confidence, m.supporting_event_ids) == ("First Name", 0.9, ["e1", "e2"])


def test_ungrounded_first_hint_does_not_block_a_later_grounded_hint() -> None:
    events = [ev("e1", at(1), technique="T1059")]
    r = build_profile(events, [{"technique_id": "T1059", "supporting_event_ids": ["ghost"]},
                               {"technique_id": "T1059", "supporting_event_ids": ["e1"]}])
    assert [m.supporting_event_ids for m in r.ttp_matches] == [["e1"]]
    assert r.dropped_ungrounded_ttp_count == 1


def test_malformed_hints_are_dropped_without_crashing() -> None:
    events = [ev("e1", at(1), technique="T1059")]
    r = build_profile(events, [123, None, "", "   ", {"technique_id": None}, {}, "T1059"])  # type: ignore[list-item]
    assert [m.technique_id for m in r.ttp_matches] == ["T1059"]
    assert r.dropped_ungrounded_ttp_count == 6


def test_hint_confidence_is_clamped_or_defaulted() -> None:
    techs = ["T1059", "T1003", "T1021", "T1071", "T1078", "T1547", "T1041", "T1204"]
    events = [ev(f"e-{t}", at(i), technique=t) for i, t in enumerate(techs)]
    hints: list[Any] = [
        {"technique_id": "T1059", "confidence": 5},
        {"technique_id": "T1003", "confidence": -3},
        {"technique_id": "T1021", "confidence": "high"},          # non-numeric -> 0.7
        {"technique_id": "T1071", "confidence": float("inf")},
        {"technique_id": "T1078"},                                # missing -> 0.7
        "T1547",                                                  # string hint -> 0.65
        {"technique_id": "T1041", "confidence": True},            # bool is not a number -> 0.7
        {"technique_id": "T1204", "confidence": float("-inf")},
    ]
    got = {m.technique_id: m.confidence for m in build_profile(events, hints).ttp_matches}
    assert got == {"T1059": 1.0, "T1003": 0.0, "T1021": 0.7, "T1071": 1.0, "T1078": 0.7,
                   "T1547": 0.65, "T1041": 0.7, "T1204": 0.0}


def test_loose_grounding_is_existence_based_by_default() -> None:
    r = build_profile([ev("benign", at(1))], [{"technique_id": "T1003.001", "supporting_event_ids": ["benign"]}])
    assert [m.technique_id for m in r.ttp_matches] == ["T1003.001"]


def test_strict_grounding_requires_matching_technique_tag() -> None:
    events = [ev("tagged", at(1), technique="T1003.001"), ev("benign", at(2))]
    hint = [{"technique_id": "T1003.001", "supporting_event_ids": ["benign", "tagged"]}]
    loose = build_profile(events, hint)
    strict = build_profile(events, hint, strict_technique_grounding=True)
    assert loose.ttp_matches[0].supporting_event_ids == ["benign", "tagged"]
    assert strict.ttp_matches[0].supporting_event_ids == ["tagged"]
    assert strict.dropped_ungrounded_event_count == 1

    only_benign = build_profile(events, [{"technique_id": "T1003.001", "supporting_event_ids": ["benign"]}],
                                strict_technique_grounding=True)
    assert only_benign.ttp_matches == [] and only_benign.dropped_ungrounded_ttp_count == 1


def test_noise_only_support_is_excluded_and_reported_by_default() -> None:
    profile = build_profile([ev("n1", at(1), technique="T1059", is_noise=True)], ["T1059"])

    assert profile.ttp_matches == []
    assert profile.excluded_noise_support_count == 1
    assert profile.noise_only_techniques == ["T1059"]
    assert profile.timeline[0].is_benign_noise is True


def test_noise_support_can_be_explicitly_enabled() -> None:
    profile = build_profile(
        [ev("n1", at(1), technique="T1059", is_noise=True)],
        ["T1059"],
        allow_noise_grounding=True,
    )

    assert [match.supporting_event_ids for match in profile.ttp_matches] == [["n1"]]
    assert profile.excluded_noise_support_count == 0


def test_mixed_noise_and_clean_support_keeps_only_clean_event_ids() -> None:
    events = [
        ev("noise", at(1), technique="T1059", is_noise=True),
        ev("clean", at(2), technique="T1059"),
    ]
    profile = build_profile(
        events,
        [{"technique_id": "T1059", "supporting_event_ids": ["noise", "clean"]}],
        strict_technique_grounding=True,
    )

    assert profile.ttp_matches[0].supporting_event_ids == ["clean"]
    assert profile.excluded_noise_support_count == 1


def test_tag_fallback_does_not_restore_noise_support() -> None:
    events = [
        ev("noise", at(1), technique="T1059", is_noise=True),
        ev("clean", at(2), technique="T1059"),
    ]
    profile = build_profile(events, ["T1059"])

    assert profile.ttp_matches[0].supporting_event_ids == ["clean"]
    assert profile.excluded_noise_support_count == 1


def test_noise_only_hint_adds_pipeline_uncertainty_and_audit_count() -> None:
    output = PerceptionPipeline(strict_technique_grounding=True).run(
        make_incident(
            [ev("noise", at(1), technique="T1059", is_noise=True)],
            hints=["T1059"],
        )
    )
    profiling = next(
        entry["metadata"]
        for entry in output.audit_trail
        if entry["step"] == "apt_profiling_complete"
    )

    assert output.ttp_matches == []
    assert output.timeline[0].is_benign_noise is True
    assert any("T1059" in uncertainty and "flagged as noise" in uncertainty
               for uncertainty in output.declared_uncertainties)
    assert profiling["excluded_noise_support_count"] == 1


# --------------------------------------------------------------------------- #
# 5. pipeline
# --------------------------------------------------------------------------- #
def test_pipeline_rejects_invalid_max_iterations() -> None:
    with pytest.raises(ValueError):
        PerceptionPipeline(max_iterations=-1)


@pytest.mark.parametrize("bad", [-0.1, 1.1, float("nan"), float("inf"), True, "0.7", None])
def test_pipeline_validates_clarity_threshold_at_construction(bad: Any) -> None:
    with pytest.raises(ValueError):
        PerceptionPipeline(min_clarity_confidence=bad)


def test_pipeline_threshold_is_coerced_to_float() -> None:
    assert PerceptionPipeline(min_clarity_confidence=1).min_clarity_confidence == 1.0


def test_output_contract_and_handoff_fields() -> None:
    inc = make_incident([ev("e1", at(5), technique="T1059.001")], hints=["T1059.001"],
                        controls=[ctl()], refs=["r1", "r1"], summary="S")
    out = PerceptionPipeline().run(inc)
    assert isinstance(out, PerceptionOutput)
    required = {"incident_id", "hosts", "summary", "timeline", "ttp_matches", "evidence_sufficient",
                "iterations_used", "max_iterations", "declared_uncertainties", "candidate_controls",
                "controls_clear", "route_to", "audit_trail", "context_refs",
                "prior_confirmed_techniques", "clarity_confidence", "clarity_components"}
    assert required <= {f.name for f in dataclasses.fields(out)}
    assert (out.incident_id, out.hosts, out.context_refs) == ("inc-1", ["win1"], ["r1"])
    assert out.summary.startswith("S Grounded ATT&CK matches:")
    assert 0.0 <= out.clarity_confidence <= 1.0
    assert out.route_to == "layer_3" and out.controls_clear is True
    assert out.prior_confirmed_techniques == []


def test_empty_incident_defaults() -> None:
    out = PerceptionPipeline().run(make_incident([], hosts=[]))
    assert out.hosts == ["unknown-host"]
    assert out.timeline == [] and out.ttp_matches == []
    assert out.evidence_sufficient is True
    assert out.route_to == "layer_2"
    assert steps(out) == ["perception_start", "sufficiency_check", "apt_profiling_complete",
                          "clarity_confidence_computed", "routing_decision"]


def test_hosts_and_refs_are_cleaned_and_deduped_order_preserved() -> None:
    out = PerceptionPipeline().run(make_incident(
        [{"event_id": "x", "timestamp": at(1)}], hosts=["primary", "b", "primary", None, 5, "  "],  # type: ignore[list-item]
        refs=["r1", "r1", "", 3]))  # type: ignore[list-item]
    assert out.hosts == ["primary", "b"]
    assert out.context_refs == ["r1"]
    assert out.timeline[0].host == "primary"          # hostless event uses first host


def test_all_junk_hosts_fall_back_to_unknown_host() -> None:
    assert PerceptionPipeline().run(make_incident([], hosts=[None, "  "])).hosts == ["unknown-host"]  # type: ignore[list-item]


def test_pipeline_does_not_mutate_incident_input() -> None:
    events = [ev("e1", at(1))]
    inc = make_incident(events, hosts=["h1"], gaps=["gap"], refs=["r"])
    fetcher = StubFetcher([{"new_events": [ev("n1", at(2))], "pivoted_hosts": ["h2"],
                            "context_refs": ["r2"], "remaining_missing_evidence": []}])
    PerceptionPipeline(evidence_fetcher=fetcher).run(inc)
    assert inc.events == [ev("e1", at(1))] and len(events) == 1
    assert inc.hosts == ["h1"] and inc.missing_evidence == ["gap"] and inc.context_refs == ["r"]


def test_fetcher_cannot_mutate_pipeline_state_through_arguments() -> None:
    class Mutator:
        def fetch_missing_evidence(self, incident_id, hosts, missing_evidence, iteration):
            missing_evidence.clear()
            hosts.append("evil-host")
            return {}

    out = PerceptionPipeline(max_iterations=3, evidence_fetcher=Mutator()).run(
        make_incident([ev("e0", at(0))], gaps=["real gap"]))
    assert out.hosts == ["win1"]
    assert out.evidence_sufficient is False and "real gap" in out.declared_uncertainties[0]


@pytest.mark.parametrize("n", [0, 1, 2, 5])
def test_loop_is_bounded_by_max_iterations_and_declares_uncertainty(n: int) -> None:
    fetcher = StubFetcher(endless_new_events)
    out = PerceptionPipeline(max_iterations=n, evidence_fetcher=fetcher).run(
        make_incident([ev("e0", at(0))], gaps=["gap A", "gap B"], controls=[ctl()]))
    assert len(fetcher.calls) == n
    assert [c["iteration"] for c in fetcher.calls] == list(range(1, n + 1))
    assert (out.iterations_used, out.max_iterations) == (n, n)
    assert out.evidence_sufficient is False
    assert len(out.declared_uncertainties) == 2
    assert all(f"{n}/{n}" in u for u in out.declared_uncertainties)
    assert any("gap A" in u for u in out.declared_uncertainties)
    assert out.route_to == "layer_2" and out.controls_clear is False
    assert steps(out).count("sufficiency_check") == n + 1
    assert steps(out).count("adaptive_evidence_fetched") == n
    assert len(out.timeline) == 1 + n


def test_early_stop_when_gaps_clear_before_limit() -> None:
    fetcher = StubFetcher(resolve_one)
    out = PerceptionPipeline(max_iterations=5, evidence_fetcher=fetcher).run(
        make_incident([ev("e0", at(0))], gaps=["a", "b"], controls=[ctl()]))
    assert len(fetcher.calls) == 2 and out.iterations_used == 2
    assert out.evidence_sufficient is True and out.declared_uncertainties == []
    assert out.route_to == "layer_3"


def test_gaps_resolved_exactly_on_last_iteration_count_as_sufficient() -> None:
    out = PerceptionPipeline(max_iterations=3, evidence_fetcher=StubFetcher(resolve_one)).run(
        make_incident([ev("e0", at(0))], gaps=["a", "b", "c"]))
    assert out.iterations_used == 3 and out.evidence_sufficient is True
    assert out.declared_uncertainties == []


def test_resolved_gaps_protocol_is_case_insensitive_and_partial() -> None:
    script = [
        {"new_events": [ev("n1", at(1))], "resolved_gaps": ["need dc logs"]},
        {"new_events": [ev("n2", at(2))], "resolved_gaps": ["NEED SMB"]},
    ]
    fetcher = StubFetcher(script)
    out = PerceptionPipeline(max_iterations=5, evidence_fetcher=fetcher).run(
        make_incident([ev("e0", at(0))], gaps=["Need DC logs", "Need SMB"]))
    assert fetcher.calls[1]["missing"] == ["Need SMB"]
    assert out.iterations_used == 2 and out.evidence_sufficient is True


def test_resolved_flag_clears_gaps_without_new_events() -> None:
    out = PerceptionPipeline(max_iterations=5, evidence_fetcher=StubFetcher([{"resolved": True}])).run(
        make_incident([ev("e0", at(0))], gaps=["a", "b"]))
    assert out.iterations_used == 1 and out.evidence_sufficient is True
    assert out.declared_uncertainties == []


def test_new_events_alone_never_resolve_gaps() -> None:
    fetcher = StubFetcher([{"new_events": [ev("n1", at(5))]}])    # no gap-update key at all
    out = PerceptionPipeline(max_iterations=3, evidence_fetcher=fetcher).run(
        make_incident([ev("e1", at(1))], gaps=["real gap"]))
    assert out.evidence_sufficient is False
    assert "real gap" in out.declared_uncertainties[0]


def test_stalled_fetcher_stops_early_and_declares_stall() -> None:
    fetcher = StubFetcher([])  # returns {} every time -> no new events
    out = PerceptionPipeline(max_iterations=5, evidence_fetcher=fetcher).run(
        make_incident([ev("e0", at(0))], gaps=["need logs"]))
    assert len(fetcher.calls) == 1 and out.iterations_used == 1
    assert out.evidence_sufficient is False
    assert "stalled" in out.declared_uncertainties[0] and "need logs" in out.declared_uncertainties[0]
    assert out.route_to == "layer_2"
    assert steps(out) == ["perception_start", "sufficiency_check", "adaptive_evidence_fetched",
                          "sufficiency_check", "apt_profiling_complete",
                          "clarity_confidence_computed", "routing_decision"]


def test_fetcher_returning_none_is_treated_as_stall() -> None:
    fetcher = StubFetcher([None, None])
    out = PerceptionPipeline(max_iterations=5, evidence_fetcher=fetcher).run(
        make_incident([ev("e0", at(0))], gaps=["g"]))
    assert len(fetcher.calls) == 1 and "stalled" in out.declared_uncertainties[0]


def test_fetcher_returning_only_duplicate_or_invalid_events_counts_as_stalled() -> None:
    bad_batch = {"new_events": [ev("e0", at(0)), {"event_id": ""}, "garbage", {"event_id": 5}],
                 "remaining_missing_evidence": ["need logs"]}
    fetcher = StubFetcher([bad_batch, bad_batch, bad_batch])
    out = PerceptionPipeline(max_iterations=5, evidence_fetcher=fetcher).run(
        make_incident([ev("e0", at(0))], gaps=["need logs"]))
    assert len(fetcher.calls) == 1
    fetched = next(a for a in out.audit_trail if a["step"] == "adaptive_evidence_fetched")
    assert fetched["metadata"]["added_events"] == 0 and fetched["metadata"]["stalled"] is True
    assert len(out.timeline) == 1


def test_no_fetcher_with_gaps_declares_stall_without_iterating() -> None:
    out = PerceptionPipeline(max_iterations=3).run(make_incident([ev("e0", at(0))], gaps=["need logs"]))
    assert out.iterations_used == 0 and out.evidence_sufficient is False
    assert "stalled" in out.declared_uncertainties[0]
    assert steps(out) == ["perception_start", "sufficiency_check", "evidence_fetch_skipped",
                          "sufficiency_check", "apt_profiling_complete",
                          "clarity_confidence_computed", "routing_decision"]


def test_no_fetcher_and_zero_max_iterations_reports_limit() -> None:
    out = PerceptionPipeline(max_iterations=0).run(make_incident([], gaps=["g"]))
    assert "0/0" in out.declared_uncertainties[0] and out.evidence_sufficient is False


def test_non_dict_and_alternate_id_events_are_handled_in_the_fetch_loop() -> None:
    fetcher = StubFetcher([{"new_events": [{"id": "x2", "timestamp": at(5), "host": "win1"}, "junk"],
                            "remaining_missing_evidence": []}])
    out = PerceptionPipeline(evidence_fetcher=fetcher).run(
        make_incident([ev("e1", at(1)), "junk-initial", {"_id": "x1", "timestamp": at(2)}], gaps=["g"]))
    assert [e.event_ids[0] for e in out.timeline] == ["e1", "x1", "x2"]


def test_alternate_id_duplicates_are_deduped_in_the_fetch_loop() -> None:
    fetcher = StubFetcher([{"new_events": [{"id": "x1", "timestamp": at(9)}],
                            "remaining_missing_evidence": ["g"]}])
    out = PerceptionPipeline(max_iterations=5, evidence_fetcher=fetcher).run(
        make_incident([{"_id": "x1", "timestamp": at(2)}, ev("e1", at(1))], gaps=["g"]))
    assert len(out.timeline) == 2 and "stalled" in out.declared_uncertainties[0]


def test_fetcher_updates_hosts_refs_hints_and_controls() -> None:
    fetched = {
        "new_events": [ev("n1", at(5), host="dc1", technique="T1003.001")],
        "pivoted_hosts": ["dc1", "win1", " ", 7],
        "ttp_hints": [{"technique_id": "T1003.001", "supporting_event_ids": ["n1"]}],
        "context_refs": ["ref-b", "ref-a", "ref-b"],
        "candidate_controls": [ctl("C-9", host="dc1")],
        "remaining_missing_evidence": [],
    }
    out = PerceptionPipeline(evidence_fetcher=StubFetcher([fetched])).run(
        make_incident([ev("e0", at(0))], gaps=["need dc logs"], refs=["ref-a"]))
    assert out.hosts == ["win1", "dc1"]
    assert out.context_refs == ["ref-a", "ref-b"]
    assert [m.technique_id for m in out.ttp_matches] == ["T1003.001"]
    assert out.ttp_matches[0].supporting_event_ids == ["n1"]
    assert [c.control_id for c in out.candidate_controls] == ["C-9"]
    assert out.route_to == "layer_3"


def test_new_event_technique_tags_are_merged_as_grounded_hints() -> None:
    fetched = {
        "new_events": [ev("new-ttp", at(5), technique="T1003.001")],
        "remaining_missing_evidence": [],
    }
    out = PerceptionPipeline(
        evidence_fetcher=StubFetcher([fetched]),
        strict_technique_grounding=True,
    ).run(make_incident([ev("initial", at(0))], gaps=["Need more evidence"]))

    assert [(match.technique_id, match.supporting_event_ids) for match in out.ttp_matches] == [
        ("T1003.001", ["new-ttp"])
    ]
    assert "Grounded ATT&CK" in out.summary
    assert 0.0 <= out.clarity_confidence <= 1.0
    assert set(out.clarity_components) == {
        "evidence_coverage",
        "ttp_grounding",
        "gap_completion",
    }
    assert any(entry["step"] == "event_technique_hints_merged" for entry in out.audit_trail)


def test_generated_controls_target_hosts_of_supporting_events() -> None:
    incident = make_incident(
        [
            ev("host-a-event", at(0), host="host-a", technique="T1059"),
            ev("host-b-event", at(1), host="host-b", technique="T1059"),
        ],
        hosts=["host-a", "host-b", "unrelated-host"],
        hints=[
            {
                "technique_id": "T1059",
                "supporting_event_ids": ["host-a-event", "host-b-event"],
            }
        ],
    )

    output = PerceptionPipeline(
        strict_technique_grounding=True,
        generate_candidate_controls=True,
    ).run(incident)

    assert {
        control.target_host for control in output.candidate_controls
    } == {"host-a", "host-b"}
    assert {
        control.control_id for control in output.candidate_controls
    } == {"C-T1059-host-a", "C-T1059-host-b"}
    assert output.route_to == "layer_3"


def test_clarity_confidence_reflects_grounding_and_unresolved_gaps() -> None:
    event = ev("grounded", at(0), technique="T1059")
    clear = PerceptionPipeline(strict_technique_grounding=True).run(
        make_incident([event], hints=["T1059"])
    )
    unresolved = PerceptionPipeline(
        max_iterations=0,
        strict_technique_grounding=True,
    ).run(make_incident([event], hints=["T1059"], gaps=["Need corroborating logs"]))

    assert clear.clarity_confidence == 1.0
    assert clear.clarity_components == {
        "evidence_coverage": 1.0,
        "ttp_grounding": 1.0,
        "gap_completion": 1.0,
    }
    assert unresolved.clarity_confidence == pytest.approx(2 / 3)
    assert unresolved.clarity_components == {
        "evidence_coverage": 1.0,
        "ttp_grounding": 1.0,
        "gap_completion": 0.0,
    }


def test_audit_trail_is_ordered_json_serializable_and_timestamped() -> None:
    fetcher = StubFetcher([{"new_events": [ev("n1", at(1))], "remaining_missing_evidence": []}])
    out = PerceptionPipeline(evidence_fetcher=fetcher).run(make_incident([ev("e0", at(0))], gaps=["g"]))
    assert steps(out) == ["perception_start", "sufficiency_check", "adaptive_evidence_fetched",
                          "sufficiency_check", "apt_profiling_complete",
                          "clarity_confidence_computed", "routing_decision"]
    json.dumps(out.audit_trail)
    stamps = [parse_timestamp(a["timestamp"]) for a in out.audit_trail]
    assert all(s.utcoffset() == timedelta(0) for s in stamps) and stamps == sorted(stamps)
    assert set(out.audit_trail[0]) == {"timestamp", "step", "detail", "metadata"}
    profiling = next(a for a in out.audit_trail if a["step"] == "apt_profiling_complete")["metadata"]
    assert profiling["duplicate_events"] == 0


def test_duplicate_events_reported_in_audit_metadata() -> None:
    out = PerceptionPipeline().run(make_incident([ev("d", at(1)), ev("d", at(2)), ev("d", at(3))]))
    profiling = next(a for a in out.audit_trail if a["step"] == "apt_profiling_complete")["metadata"]
    assert profiling["duplicate_events"] == 2


def test_custom_min_clarity_confidence_changes_route() -> None:
    inc = lambda: make_incident([ev("e0", at(0))], controls=[ctl(conf=0.8)])
    assert PerceptionPipeline(min_clarity_confidence=0.7).run(inc()).route_to == "layer_3"
    assert PerceptionPipeline(min_clarity_confidence=0.9).run(inc()).route_to == "layer_2"


def test_require_all_controls_clear_option_flows_through_pipeline() -> None:
    mixed = lambda: make_incident([ev("e0", at(0))], controls=[ctl("a"), ctl("b", clear=False)])
    assert PerceptionPipeline().run(mixed()).route_to == "layer_3"
    assert PerceptionPipeline(require_all_controls_clear=True).run(mixed()).route_to == "layer_2"
    all_clear = make_incident([ev("e0", at(0))], controls=[ctl("a"), ctl("b")])
    assert PerceptionPipeline(require_all_controls_clear=True).run(all_clear).route_to == "layer_3"


def test_strict_grounding_option_flows_through_pipeline() -> None:
    inc = lambda: make_incident([ev("benign", at(1))],
                                hints=[{"technique_id": "T1003.001", "supporting_event_ids": ["benign"]}])
    assert len(PerceptionPipeline().run(inc()).ttp_matches) == 1
    assert PerceptionPipeline(strict_technique_grounding=True).run(inc()).ttp_matches == []


def test_pipeline_is_deterministic_for_shuffled_input() -> None:
    base = [ev(f"e{i}", at(i * 7), technique="T1059" if i % 10 == 0 else None) for i in range(200)]
    hints = [{"technique_id": "T1059", "supporting_event_ids": [f"e{i}" for i in range(0, 200, 10)]}]
    outs = []
    for seed in (1, 2, 3):
        shuffled = base[:]
        random.Random(seed).shuffle(shuffled)
        outs.append(PerceptionPipeline().run(make_incident(shuffled, hints=hints)))
    assert outs[0].timeline == outs[1].timeline == outs[2].timeline
    assert outs[0].ttp_matches == outs[1].ttp_matches == outs[2].ttp_matches


# --------------------------------------------------------------------------- #
# 6. feedback persistence, prior techniques, cross-run reuse
# --------------------------------------------------------------------------- #
def test_apply_feedback_persists_both_feedback_types_in_order() -> None:
    store = WriteOnlyStore()
    pipe = PerceptionPipeline(shared_store=store)
    a = FeedbackRecord("inc-1", "analyst_review", "true_positive", "ok", confirmed_techniques=["T1059.001"])
    v = FeedbackRecord("inc-1", "verification", "applied_ok", "isolation verified", approved_controls=["C-1"])
    assert pipe.apply_feedback(a) is a and pipe.apply_feedback(v) is v
    assert store.records == [a, v] and pipe.recorded_feedback == [a, v]


def test_shared_store_reads_and_feedback_persistence_are_audited() -> None:
    store = ReaderStore(records=[
        FeedbackRecord("inc-1", "analyst_review", "true_positive", "confirmed",
                       confirmed_techniques=["T1059"])
    ])
    pipe = PerceptionPipeline(shared_store=store)
    output = pipe.run(make_incident([ev("e1", at(1))]))

    read_audit = next(entry for entry in output.audit_trail
                      if entry["step"] == "shared_store_read")
    assert read_audit["metadata"] == {
        "status": "success",
        "confirmed_technique_count": 1,
        "error_type": None,
        "incident_id": "inc-1",
    }

    feedback = FeedbackRecord("inc-1", "analyst_review", "true_positive", "confirmed")
    pipe.apply_feedback(feedback)
    assert output.audit_trail[-1]["step"] == "feedback_persistence"
    assert output.audit_trail[-1]["metadata"]["status"] == "persisted"


def test_apply_feedback_without_store_only_logs() -> None:
    pipe = PerceptionPipeline()
    fb = FeedbackRecord("inc-1", "analyst_review", "false_positive", "noise")
    pipe.apply_feedback(fb)
    assert pipe.recorded_feedback == [fb]


def test_prior_techniques_empty_without_store_or_feedback() -> None:
    assert PerceptionPipeline().run(make_incident([ev("e", at(1))])).prior_confirmed_techniques == []
    assert PerceptionPipeline(shared_store=WriteOnlyStore()).run(
        make_incident([ev("e", at(1))])).prior_confirmed_techniques == []


def test_prior_techniques_from_same_incident_local_log_only() -> None:
    pipe = PerceptionPipeline(shared_store=WriteOnlyStore())
    pipe.apply_feedback(FeedbackRecord("inc-1", "analyst_review", "true_positive", "n",
                                       confirmed_techniques=["t1059"]))
    assert pipe.run(make_incident([ev("e", at(1))], incident_id="inc-1")).prior_confirmed_techniques == ["T1059"]
    assert pipe.run(make_incident([ev("e", at(1))], incident_id="inc-2")).prior_confirmed_techniques == []


def test_prior_techniques_never_become_ttps_without_observed_evidence() -> None:
    store = ReaderStore(records=[FeedbackRecord("old", "analyst_review", "true_positive", "n",
                                                confirmed_techniques=["T1003.001", "T1041"])])
    out = PerceptionPipeline(shared_store=store).run(
        make_incident([ev("e1", at(1))], incident_id="new"))        # nothing observed, no hints
    assert out.prior_confirmed_techniques == ["T1003.001", "T1041"]
    assert out.ttp_matches == []
    assert store.reader_calls == ["new"]


def test_feedback_enriches_later_runs_but_never_fabricates_ttps() -> None:
    store = ReaderStore()
    pipe = PerceptionPipeline(shared_store=store)

    run1 = pipe.run(make_incident(
        [ev("a1", at(1), technique="T1059.001"), ev("a2", at(2), technique="T1003.001")],
        incident_id="inc-1", hints=["T1059.001", "T1003.001"], controls=[ctl("isolate-win1")]))
    pipe.apply_feedback(FeedbackRecord(
        "inc-1", "analyst_review", "true_positive", "confirmed",
        confirmed_techniques=[m.technique_id for m in run1.ttp_matches], approved_controls=["isolate-win1"]))
    pipe.apply_feedback(FeedbackRecord("inc-9", "analyst_review", "false_positive", "other alert",
                                       confirmed_techniques=["T1486"]))      # reader must ignore this
    pipe.apply_feedback(FeedbackRecord("inc-1", "verification", "applied_ok", "ok",
                                       approved_controls=["isolate-win1"]))
    assert store.get_confirmed_techniques() == ["T1059.001", "T1003.001"]

    history = store.get_confirmed_techniques()
    run2 = pipe.run(make_incident(
        [ev("b1", at(1), technique="T1059.001")], incident_id="inc-2", hints=history,
        controls=[ctl(cid) for cid in approved_controls(store.records)]))
    assert run2.prior_confirmed_techniques == ["T1059.001", "T1003.001"]
    assert [m.technique_id for m in run2.ttp_matches] == ["T1059.001"]      # T1003.001 not observed -> dropped
    assert run2.route_to == "layer_3"

    pipe.apply_feedback(FeedbackRecord("inc-2", "verification", "rolled_back", "broke prod",
                                       approved_controls=["isolate-win1"]))
    run3 = pipe.run(make_incident(
        [ev("c1", at(1), technique="T1059.001")], incident_id="inc-3", hints=history,
        controls=[ctl(cid) for cid in approved_controls(store.records)]))
    assert run3.route_to == "layer_2"


# --------------------------------------------------------------------------- #
# 7. end-to-end scenarios
# --------------------------------------------------------------------------- #
def test_scenario_caldera_lab_with_ghosts_noise_clear_control() -> None:
    noise = [ev(f"ghosts-{i}", at(i * 13), host="win1" if i % 2 else "win2", source="ghosts",
                desc="benign user browsing", is_noise=True) for i in range(200)]
    attack = [
        ev("cal-1", at(500), "win1", "T1059.001", "caldera", "CALDERA PowerShell execution"),
        ev("cal-2", at(1200), "win1", "T1003.001", "sysmon", "LSASS memory access"),
        ev("cal-3", at(2000), "win2", "T1021.001", "sysmon", "RDP lateral movement"),
    ]
    events = noise + attack
    random.Random(7).shuffle(events)
    hints = [
        {"technique_id": "T1059.001", "supporting_event_ids": ["cal-1"]},
        {"technique_id": "T1003.001", "supporting_event_ids": ["cal-2"]},
        {"technique_id": "T1021.001", "supporting_event_ids": ["cal-3"]},
        {"technique_id": "T1486", "supporting_event_ids": ["cal-999"]},   # fabricated
        "T1567",                                                           # no supporting telemetry
    ]
    out = PerceptionPipeline(strict_technique_grounding=True).run(make_incident(
        events, hosts=["win1", "win2"], hints=hints, controls=[ctl("isolate-win1", conf=0.92)]))
    assert len(out.timeline) == 203
    assert all(a.timestamp <= b.timestamp for a, b in zip(out.timeline, out.timeline[1:]))
    assert sum(e.is_benign_noise for e in out.timeline) == 200
    assert [e.event_ids[0] for e in out.timeline if not e.is_benign_noise] == ["cal-1", "cal-2", "cal-3"]
    assert [e.event_ids[0] for e in out.timeline if e.technique_id] == ["cal-1", "cal-2", "cal-3"]
    assert {m.technique_id for m in out.ttp_matches} == {"T1059.001", "T1003.001", "T1021.001"}
    profiling = next(a for a in out.audit_trail if a["step"] == "apt_profiling_complete")["metadata"]
    assert profiling["dropped_ungrounded_ttps"] == 2 and profiling["dropped_ungrounded_events"] == 1
    assert out.evidence_sufficient and out.route_to == "layer_3"


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("control,expected_route", [
    (ctl("token-containment", host="dc-01", clear=False, conf=0.5), "layer_2"),
    (ctl("isolate-dc-01", host="dc-01", clear=True, conf=0.9), "layer_3"),
])
def test_scenario_otrf_apt29_multistage(control: CandidateControl, expected_route: str, strict: bool) -> None:
    events = [
        ev("ap-5", "2026-11-30T05:55:00-05:00", "dc-01", "T1041"),            # 10:55Z
        ev("ap-2", "2026-11-30T12:20:00+02:00", "wkstn-apt29", "T1003.001"),  # 10:20Z
        ev("ap-4", "2026-11-30T10:50:00Z", "dc-01", "T1078"),
        ev("ap-1", "2026-11-30T10:00:00+0000", "wkstn-apt29", "T1059.001"),
        ev("ap-3", "2026-11-30T10:40:00Z", "dc-01", "T1021.001"),
    ]
    hints = [{"technique_id": t, "supporting_event_ids": [e]} for t, e in
             [("T1059.001", "ap-1"), ("T1003.001", "ap-2"), ("T1021.001", "ap-3"),
              ("T1078", "ap-4"), ("T1041", "ap-5")]]
    out = PerceptionPipeline(strict_technique_grounding=strict).run(
        make_incident(events, hosts=["wkstn-apt29"], hints=hints, controls=[control]))
    assert [e.technique_id for e in out.timeline] == ["T1059.001", "T1003.001", "T1021.001", "T1078", "T1041"]
    assert {e.host for e in out.timeline} == {"wkstn-apt29", "dc-01"}
    by_id = {m.technique_id: m for m in out.ttp_matches}
    assert by_id["T1003.001"].technique_name == "OS Credential Dumping: LSASS Memory"
    assert by_id["T1003.001"].tactic == "Credential Access"
    assert by_id["T1041"].tactic == "Exfiltration"
    assert out.evidence_sufficient and out.declared_uncertainties == []
    assert out.route_to == expected_route


def _dapt_incident(initial_hint_ids: list[str]) -> EnrichedIncidentInput:
    return make_incident(
        [ev("dapt-1", at(0), "web-1", None, "suricata", "recon scan"),
         ev("dapt-2", at(60), "app-server-1", "T1059", "sysmon", "webshell command execution")],
        hosts=["app-server-1"],
        hints=[{"technique_id": "T1041", "supporting_event_ids": initial_hint_ids}],
        gaps=["Confirm exfiltration destination byte volume"],
        controls=[ctl("isolate-app-server-1", host="app-server-1", conf=0.85)])


def test_scenario_dapt2020_gap_resolved_grounds_previously_ungrounded_ttp() -> None:
    script = [
        {"new_events": [ev("dapt-3", at(120), "app-server-1", "T1071", "suricata", "C2 beacon")],
         "pivoted_hosts": ["db-1"],
         "remaining_missing_evidence": ["Confirm exfiltration destination byte volume"]},
        {"new_events": [ev("dapt-exfil", at(300), "db-1", "T1041", "suricata", "large outbound transfer")],
         "resolved_gaps": ["confirm exfiltration destination byte volume"]},
    ]
    out = PerceptionPipeline(max_iterations=3, evidence_fetcher=StubFetcher(script)).run(
        _dapt_incident(["dapt-exfil"]))        # hint references evidence not yet observed
    assert out.iterations_used == 2 and out.evidence_sufficient is True
    assert out.hosts == ["app-server-1", "db-1"]
    assert [e.event_ids[0] for e in out.timeline] == ["dapt-1", "dapt-2", "dapt-3", "dapt-exfil"]
    assert [(m.technique_id, m.supporting_event_ids) for m in out.ttp_matches] == [
        ("T1041", ["dapt-exfil"]),
        ("T1071", ["dapt-3"]),
    ]
    assert out.route_to == "layer_3"


def test_scenario_dapt2020_gap_unresolved_drops_ttp_and_declares_uncertainty() -> None:
    def partial(i: int, hosts: list[str], missing: list[str]) -> dict[str, Any]:
        return {"new_events": [ev(f"dapt-p{i}", at(100 + 60 * i), hosts[0], None, "suricata", "partial telemetry")],
                "remaining_missing_evidence": missing}

    out = PerceptionPipeline(max_iterations=2, evidence_fetcher=StubFetcher(partial)).run(
        _dapt_incident(["dapt-exfil"]))
    assert out.iterations_used == 2 and out.evidence_sufficient is False
    assert out.ttp_matches == []
    assert len(out.declared_uncertainties) == 1
    assert "Confirm exfiltration destination byte volume" in out.declared_uncertainties[0]
    assert "2/2" in out.declared_uncertainties[0]
    assert out.route_to == "layer_2"


# --------------------------------------------------------------------------- #
# 8. scale / optimality
# --------------------------------------------------------------------------- #
def test_scale_20k_events_fast_sorted_and_order_independent() -> None:
    n = 20_000
    base = [ev(f"e{i}", at(i), host=f"h{i % 10}") for i in range(n)]
    a, b = base[:], base[:]
    random.Random(1).shuffle(a)
    random.Random(2).shuffle(b)
    start = time.perf_counter()
    ra = build_profile(a)
    elapsed = time.perf_counter() - start
    rb = build_profile(b)
    assert elapsed < 5.0, f"build_profile took {elapsed:.2f}s for {n} events"
    assert [e.event_ids[0] for e in ra.timeline] == [f"e{i}" for i in range(n)]
    assert ra.timeline == rb.timeline


def test_scale_many_hints_each_grounded_independently() -> None:
    events = [ev(f"e{i}", at(i)) for i in range(5000)]
    hints = [{"technique_id": f"T{2000 + k}", "supporting_event_ids": [f"e{k}", f"e{k + 1}", f"ghost-{k}"]}
             for k in range(2000)]
    start = time.perf_counter()
    r = build_profile(events, hints)
    elapsed = time.perf_counter() - start
    assert elapsed < 5.0, f"hint grounding took {elapsed:.2f}s"
    assert len(r.ttp_matches) == 2000
    assert r.ttp_matches[10].supporting_event_ids == ["e10", "e11"]
    assert r.dropped_ungrounded_event_count == 2000 and r.dropped_ungrounded_ttp_count == 0


def test_scale_pipeline_dedupes_large_fetch_batches() -> None:
    initial = [ev(f"e{j}", at(j)) for j in range(5000)]

    def big_batch(i: int, hosts: list[str], missing: list[str]) -> dict[str, Any]:
        fresh = [ev(f"p{i}-{j}", at(10_000 * i + j), hosts[0]) for j in range(2000)]
        dupes = [ev(f"e{j}", at(j)) for j in range(2000)]
        return {"new_events": fresh + dupes, "remaining_missing_evidence": missing}

    start = time.perf_counter()
    out = PerceptionPipeline(max_iterations=3, evidence_fetcher=StubFetcher(big_batch)).run(
        make_incident(initial, gaps=["unresolvable"]))
    elapsed = time.perf_counter() - start
    assert elapsed < 10.0, f"pipeline took {elapsed:.2f}s"
    added = [a["metadata"]["added_events"] for a in out.audit_trail if a["step"] == "adaptive_evidence_fetched"]
    assert added == [2000, 2000, 2000]
    assert len(out.timeline) == 5000 + 6000
    assert out.evidence_sufficient is False and "3/3" in out.declared_uncertainties[0]


# --------------------------------------------------------------------------- #
# 9. regression tests for previously-known gaps (now fixed)
# --------------------------------------------------------------------------- #
def test_fixed_nan_confidence_should_not_become_max_confidence() -> None:
    r = build_profile([ev("e1", at(1))], [{"technique_id": "T1059", "supporting_event_ids": ["e1"],
                                           "confidence": float("nan")}])
    assert r.ttp_matches[0].confidence <= 0.7


def test_fixed_same_technique_hints_should_merge_supporting_events() -> None:
    events = [ev("e1", at(1), technique="T1059"), ev("e2", at(2), technique="T1059")]
    r = build_profile(events, [{"technique_id": "T1059", "supporting_event_ids": ["e1"]},
                               {"technique_id": "T1059", "supporting_event_ids": ["e2"]}])
    assert r.ttp_matches[0].supporting_event_ids == ["e1", "e2"]


def test_fixed_hosts_and_refs_should_dedupe_after_stripping() -> None:
    out = PerceptionPipeline().run(make_incident([], hosts=[" a", "a"], refs=[" r", "r"]))
    assert out.hosts == ["a"] and out.context_refs == ["r"]


def test_fixed_prior_techniques_should_ignore_non_confirming_feedback() -> None:
    pipe = PerceptionPipeline()
    pipe.apply_feedback(FeedbackRecord("inc-1", "analyst_review", "false_positive", "noise",
                                       confirmed_techniques=["T1486"]))
    pipe.apply_feedback(FeedbackRecord("inc-1", "verification", "rolled_back", "n",
                                       confirmed_techniques=["T1041"]))
    assert pipe.run(make_incident([ev("e", at(1))], incident_id="inc-1")).prior_confirmed_techniques == []


def test_fixed_reader_failure_should_not_abort_perception() -> None:
    class BrokenReader(WriteOnlyStore):
        def get_confirmed_techniques(self, incident_id: str | None = None) -> list[str]:
            raise RuntimeError("chroma down")

    out = PerceptionPipeline(shared_store=BrokenReader()).run(make_incident([ev("e", at(1))]))
    assert out.prior_confirmed_techniques == []


def test_fixed_invalid_fetched_controls_should_be_ignored() -> None:
    fetcher = StubFetcher([{"new_events": [ev("n1", at(5))], "remaining_missing_evidence": [],
                            "candidate_controls": [{"control_id": "x"}]}])
    out = PerceptionPipeline(evidence_fetcher=fetcher).run(make_incident([ev("e1", at(1))], gaps=["g"]))
    assert out.route_to == "layer_2"


def test_fixed_unknown_feedback_type_should_be_rejected() -> None:
    with pytest.raises(ValueError):
        submit_feedback(FeedbackRecord("inc", "garbage", "tp", "n"))  # type: ignore[arg-type]


def test_fixed_failed_store_write_should_not_leave_feedback_in_log() -> None:
    class Boom:
        def record_feedback(self, feedback: FeedbackRecord) -> None:
            raise RuntimeError("db down")

    pipe = PerceptionPipeline(shared_store=Boom())
    with pytest.raises(RuntimeError):
        pipe.apply_feedback(FeedbackRecord("inc", "analyst_review", "tp", "n"))
    assert pipe.recorded_feedback == []

def test_end_to_end_preprocessor_enricher_to_pipeline(tmp_path) -> None:
    import json

    from verdict.knowledge.mitre_loader import ingest_mitre
    from verdict.knowledge.vector_store import VectorStore
    from verdict.layer1_perception.preprocessor import run_pipeline
    from verdict.perception.enrichment import (
        Enricher,
        explained_to_pipeline_input,
        group_to_incident,
    )
    from verdict.perception.pipeline import PerceptionPipeline

    stix_path = tmp_path / "mitre.json"
    stix_path.write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "type": "attack-pattern",
                        "name": "Command and Scripting Interpreter: PowerShell",
                        "description": "Adversaries abuse powershell.exe.",
                        "kill_chain_phases": [{"phase_name": "execution"}],
                        "external_references": [
                            {"source_name": "mitre-attack", "external_id": "T1059.001"}
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    store = VectorStore(path=str(tmp_path / "chroma"))
    ingest_mitre(store, str(stix_path))

    class StubLLM:
        def chat_json(self, system: str, user: str) -> dict[str, Any]:
            return {
                "summary": "PowerShell execution observed on host.",
                "attack_stage": "execution",
                "likely_benign": False,
                "confidence": 0.85,
                "ttp_hints": [
                    {
                        "technique_id": "T1059.001",
                        "justification": "PowerShell command line in event.",
                        "evidence_event_ids": ["E1"],
                    },
                    {
                        "technique_id": "T9999",
                        "justification": "Not in retrieved context.",
                        "evidence_event_ids": ["E1"],
                    },
                ],
                "missing_evidence": ["parent process tree"],
            }

    raw_events = [
        {
            "id": "raw-ps-001",
            "timestamp": "2026-11-30T10:00:00Z",
            "agent": {"name": "WIN-WORKSTATION-01"},
            "rule": {"id": "100001", "level": 10, "description": "Encoded PowerShell"},
            "data": {"win": {"eventdata": {"image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "commandLine": "powershell.exe -enc AAA"}}},
        }
    ]
    norm_events, groups = run_pipeline(raw_events)
    assert len(norm_events) >= 1
    assert len(groups) >= 1

    incident = group_to_incident(groups[0], norm_events)
    explained = Enricher(store=store, llm=StubLLM()).enrich(incident)
    pipeline_input = explained_to_pipeline_input(incident, explained)
    output = PerceptionPipeline().run(pipeline_input)

    assert len(output.timeline) >= 1
    assert any(m.technique_id == "T1059.001" for m in output.ttp_matches)
    assert all(m.technique_id != "T9999" for m in output.ttp_matches)
    assert any(norm_events[0].event_id in m.supporting_event_ids for m in output.ttp_matches if m.technique_id == "T1059.001")
    assert any("parent process tree" in u for u in output.declared_uncertainties)
    assert any(ref.startswith("MITRE:") for ref in output.context_refs)
    assert output.route_to == "layer_2"
