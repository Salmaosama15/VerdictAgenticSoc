from verdict.perception.control_mapper import map_candidate_controls
from verdict.perception.schemas import CandidateControl, TTPMatch


def test_candidate_control_mapper_maps_grounded_ttp():
    controls = map_candidate_controls(
        [TTPMatch(
            technique_id="T1059.001",
            technique_name="PowerShell",
            supporting_event_ids=["evt-1"],
            confidence=0.9,
        )],
        ["Host-A", "host-b", "host-a"],
        evidence_sufficient=True,
    )

    assert len(controls) == 1
    assert isinstance(controls[0], CandidateControl)
    assert controls[0].control_id == "C-T1059.001"
    assert controls[0].target_host == "host-a"
    assert controls[0].clear_to_apply is True


def test_candidate_control_mapper_is_unclear_without_sufficient_evidence():
    controls = map_candidate_controls(
        [TTPMatch(
            technique_id="T1059",
            technique_name="Command and Scripting",
            supporting_event_ids=["evt-1"],
            confidence=0.9,
        )],
        ["host-a"],
        evidence_sufficient=False,
    )

    assert controls[0].clear_to_apply is False
    assert controls[0].confidence <= 0.49
