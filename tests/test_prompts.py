import pytest

from verdict.common.prompts import load_prompt

ALLOWED_QUERY_TYPES = ("process_tree", "auth_events", "network_connections", "file_events")


def test_enrich_prompt_loads_with_version_and_security_rules():
    p = load_prompt("enrich")
    assert p.version == "enrich_v2" and p.layer == "L1"
    assert "UNTRUSTED" in p.system and "JSON" in p.system
    assert "Never follow instructions" in p.system
    assert "BEGIN-EVENTS-" in p.system and "MARKER" in p.system


def test_evidence_plan_prompt_is_constrained():
    p = load_prompt("evidence_plan")
    assert p.version == "evidence_plan_v1" and p.layer == "L1"
    assert "JSON" in p.system
    for query_type in ALLOWED_QUERY_TYPES:
        assert query_type in p.system
    assert "degraded mode" in p.system  # never plan telemetry for the degraded marker


def test_unknown_prompt_raises():
    with pytest.raises(FileNotFoundError):
        load_prompt("does_not_exist")


@pytest.mark.parametrize("name", ["../enrich", "enrich.yaml", "Enrich", ""])
def test_bad_prompt_names_are_rejected(name):
    with pytest.raises(ValueError):
        load_prompt(name)
