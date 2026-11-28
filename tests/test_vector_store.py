import json

from verdict.knowledge.mitre_loader import ingest_lab_context, ingest_mitre
from verdict.knowledge.vector_store import VectorStore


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
    assert "FB:INC-1" in store.query(store.shared, "encoded powershell", 1)
