import json
from datetime import datetime

import pytest

from verdict.common.schemas import Event, Incident
from verdict.knowledge.mitre_loader import ingest_mitre
from verdict.knowledge.vector_store import VectorStore
from verdict.perception.enrichment import (
    Enricher,
    EnrichmentValidationError,
    validate_missing_evidence_response,
)


class FakeLLM:
    def chat_json(self, system, user):
        return {
            "summary": "Encoded PowerShell launched from Word.",
            "attack_stage": "execution",
            "likely_benign": False,
            "confidence": 0.8,
            "ttp_hints": [
                {
                    "technique_id": "T1059.001",
                    "justification": "encoded command",
                    "evidence_event_ids": ["E1"],
                },
                {
                    "technique_id": "T9999",
                    "justification": "invented",
                    "evidence_event_ids": ["E1"],
                },
                {
                    "technique_id": "T1003",
                    "justification": "fake event id",
                    "evidence_event_ids": ["E99"],
                },
            ],
            "missing_evidence": ["parent process tree on WIN-01"],
        }


def _tech(tid, name, desc, phase):
    return {
        "type": "attack-pattern",
        "name": name,
        "description": desc,
        "kill_chain_phases": [{"phase_name": phase}],
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
    }


def test_enrich_drops_ungrounded_ttps(tmp_path):
    stix = tmp_path / "mitre.json"
    stix.write_text(
        json.dumps(
            {
                "objects": [
                    _tech(
                        "T1059.001",
                        "PowerShell",
                        "Adversaries abuse powershell.exe and encoded commands.",
                        "execution",
                    ),
                    _tech(
                        "T1003",
                        "OS Credential Dumping",
                        "Adversaries dump credentials from lsass.",
                        "credential-access",
                    ),
                ]
            }
        ),
        encoding="utf-8",
    )
    store = VectorStore(path=str(tmp_path / "chroma"))
    ingest_mitre(store, str(stix))

    event = Event(
        ts=datetime(2026, 11, 29, 10, 0),
        host="WIN-01",
        source="sysmon",
        raw={
            "data": {
                "win": {
                    "eventdata": {
                        "commandLine": "powershell.exe -enc JABz",
                        "parentImage": "winword.exe",
                    }
                }
            }
        },
    )
    enricher = Enricher(store=store, llm=FakeLLM())
    result = enricher.enrich(Incident(incident_id="INC-1", events=[event]))

    assert [h.technique_id for h in result.ttp_hints] == ["T1059.001"]
    assert len(result.validation_notes) == 2
    assert result.missing_evidence == ["parent process tree on WIN-01"]
    assert any(ref.startswith("MITRE:") for ref in result.context_refs)
    assert enricher.last_retrieval_audit["metadata"]["collections"]["mitre_attack"] == {
        "available_count": 2,
        "retrieved_count": 2,
    }
    assert enricher.last_retrieval_audit["metadata"]["collections"]["lab_context"] == {
        "available_count": 0,
        "retrieved_count": 0,
    }


@pytest.mark.parametrize(
    "response",
    [
        {},
        {"missing_evidence": "not-a-list"},
        {"missing_evidence": [""]},
        {"missing_evidence": [123]},
    ],
)
def test_missing_evidence_response_is_strict(response):
    with pytest.raises((TypeError, ValueError)):
        validate_missing_evidence_response(response)


@pytest.mark.parametrize(
    "response",
    [
        [],
        {"missing_evidence": [], "ttp_hints": ["not-an-object"]},
        {"missing_evidence": [], "ttp_hints": [{"technique_id": 123}]},
        {"missing_evidence": [], "likely_benign": "false"},
        {"missing_evidence": [], "summary": 123},
        {"missing_evidence": ["x" * 1025]},
    ],
)
def test_enrichment_schema_rejects_malformed_responses(tmp_path, response):
    class StaticLLM:
        def chat_json(self, system, user):
            return response

    store = VectorStore(path=str(tmp_path / "chroma"))
    enricher = Enricher(store=store, llm=StaticLLM())

    with pytest.raises(EnrichmentValidationError):
        enricher.enrich(Incident(incident_id="INC-VALIDATION", events=[]))


def test_enrichment_retries_one_schema_failure(tmp_path):
    class ScriptedLLM:
        def __init__(self):
            self.responses = [
                {"missing_evidence": ["wrong", 123]},
                {"summary": "valid response", "missing_evidence": []},
            ]

        def chat_json(self, system, user):
            return self.responses.pop(0)

    llm = ScriptedLLM()
    result = Enricher(
        store=VectorStore(path=str(tmp_path / "chroma")),
        llm=llm,
    ).enrich(Incident(incident_id="INC-RETRY", events=[]))

    assert result.summary == "valid response"
    assert result.missing_evidence == []
    assert llm.responses == []
