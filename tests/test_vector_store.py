import json

import pytest

from verdict.knowledge.mitre_loader import ingest_lab_context, ingest_mitre
from verdict.knowledge.vector_store import VectorStore
from verdict.perception.schemas import FeedbackRecord


def _tech(tid, name, desc, phase):
    return {
        "type": "attack-pattern",
        "name": name,
        "description": desc,
        "kill_chain_phases": [{"phase_name": phase}],
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
    }


def test_retrieval_and_feedback(tmp_path):
    stix = tmp_path / "mitre.json"
    stix.write_text(
        json.dumps(
            {
                "objects": [
                    _tech(
                        "T1059.001",
                        "PowerShell",
                        "Adversaries abuse powershell.exe commands and scripts, including encoded commands.",
                        "execution",
                    ),
                    _tech(
                        "T1003",
                        "OS Credential Dumping",
                        "Adversaries dump credentials from lsass memory.",
                        "credential-access",
                    ),
                ]
            }
        ),
        encoding="utf-8",
    )
    lab = tmp_path / "lab"
    lab.mkdir()
    (lab / "lab.md").write_text(
        "## GHOSTS noise\nGHOSTS runs benign PowerShell admin tasks.\n\n## Critical assets\nThe Domain Controller.",
        encoding="utf-8",
    )

    store = VectorStore(path=str(tmp_path / "chroma"))
    assert ingest_mitre(store, str(stix)) == 2
    assert ingest_lab_context(store, str(lab)) == 2

    hits = store.query(store.mitre, "powershell.exe -enc JAB...", 1)
    assert "MITRE:T1059.001" in hits

    store.add_feedback("INC-1", "encoded powershell", ["T1059.001"], "true_positive")
    assert any(
        feedback_id.startswith("FB:INC-1:")
        for feedback_id in store.query(store.shared, "encoded powershell", 1)
    )


def test_collection_counts_report_all_rag_collections(tmp_path):
    store = VectorStore(path=str(tmp_path / "chroma"))

    assert store.collection_counts() == {
        "mitre_attack": 0,
        "lab_context": 0,
        "shared_store": 0,
    }

    store.upsert(
        store.mitre,
        ["MITRE:T1059"],
        ["PowerShell"],
        [{"technique_id": "T1059"}],
    )
    store.upsert(
        store.shared,
        ["FB:INC-1"],
        ["Confirmed incident"],
        [{"incident_id": "INC-1"}],
    )

    assert store.collection_counts() == {
        "mitre_attack": 1,
        "lab_context": 0,
        "shared_store": 1,
    }


def test_shared_store_is_incident_scoped(tmp_path):
    store = VectorStore(path=str(tmp_path / "shared"))
    store.record_feedback(FeedbackRecord(
        incident_id="INC-A",
        feedback_type="analyst_review",
        verdict="true_positive",
        notes="confirmed",
        confirmed_techniques=["T1059.001", "t1003"],
    ))
    store.record_feedback(FeedbackRecord(
        incident_id="INC-B",
        feedback_type="analyst_review",
        verdict="true_positive",
        notes="confirmed",
        confirmed_techniques=["T1078"],
    ))

    assert store.get_confirmed_techniques("INC-A") == ["T1003", "T1059.001"]
    assert store.get_confirmed_techniques("INC-B") == ["T1078"]
    assert store.get_confirmed_techniques() == ["T1003", "T1059.001", "T1078"]


def test_feedback_is_append_only_and_reads_legacy_records(tmp_path):
    store = VectorStore(path=str(tmp_path / "shared"))
    store.upsert(
        store.shared,
        ["FB:INC-A"],
        ["Legacy feedback"],
        [{
            "incident_id": "INC-A",
            "verdict": "true_positive",
            "feedback_type": "analyst_review",
            "techniques": "T1003",
        }],
    )
    store.record_feedback(FeedbackRecord(
        incident_id="INC-A",
        feedback_type="analyst_review",
        verdict="true_positive",
        notes="new analyst review",
        confirmed_techniques=["T1059"],
    ))
    store.record_feedback(FeedbackRecord(
        incident_id="INC-A",
        feedback_type="verification",
        verdict="applied_ok",
        notes="verification",
        confirmed_techniques=["T1078"],
    ))

    feedback_ids = store.shared.get(include=["metadatas"])["ids"]
    assert "FB:INC-A" in feedback_ids
    assert len(feedback_ids) == 3
    assert len(set(feedback_ids)) == 3
    assert store.get_confirmed_techniques("INC-A") == ["T1003", "T1059"]


def test_shared_store_persistence_failure_does_not_add_local_feedback(tmp_path, monkeypatch):
    store = VectorStore(path=str(tmp_path / "shared"))
    record = FeedbackRecord(
        incident_id="INC-A",
        feedback_type="analyst_review",
        verdict="true_positive",
        notes="confirmed",
        confirmed_techniques=["T1059"],
    )

    def fail_upsert(*_args, **_kwargs):
        raise RuntimeError("storage unavailable")

    monkeypatch.setattr(store, "upsert", fail_upsert)
    with pytest.raises(RuntimeError, match="storage unavailable"):
        store.record_feedback(record)
    assert store._feedback_log == []
