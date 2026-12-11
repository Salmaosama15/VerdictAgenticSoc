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


def test_candidate_controls_target_only_hosts_with_supporting_events():
    controls = map_candidate_controls(
        [TTPMatch(
            technique_id="T1059",
            technique_name="Command and Scripting",
            supporting_event_ids=["evt-a", "evt-b", "evt-c"],
            confidence=0.9,
        )],
        ["host-a", "host-b", "unrelated-host"],
        evidence_sufficient=True,
        event_hosts={
            "evt-a": "Host-A",
            "evt-b": "host-b",
            "evt-c": "HOST-A",
        },
    )

    assert [(control.target_host, control.control_id) for control in controls] == [
        ("host-a", "C-T1059-host-a"),
        ("host-b", "C-T1059-host-b"),
    ]
    assert "evt-a, evt-c" in controls[0].rationale
    assert "evt-b" in controls[1].rationale
