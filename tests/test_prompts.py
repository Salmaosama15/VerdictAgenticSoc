from verdict.common.prompts import load_prompt


def test_enrich_prompt_loads_with_version_and_security_rules():
    p = load_prompt("enrich")
    assert p.version == "enrich_v2" and p.layer == "L1"
    assert "UNTRUSTED" in p.system and "JSON" in p.system
