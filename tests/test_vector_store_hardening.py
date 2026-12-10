import json
import re
import zlib

import pytest
from chromadb.api.types import EmbeddingFunction

from verdict.knowledge.mitre_loader import ingest_lab_context, ingest_mitre, parse_mitre
from verdict.knowledge.vector_store import VectorStore


class HashEmbedding(EmbeddingFunction):
    """Tiny deterministic bag-of-words embedder: no model download, no network."""

    def __init__(self):
        pass

    def __call__(self, input):  # chroma requires this exact parameter name
        vectors = []
        for text in input:
            vec = [0.0] * 64
            for token in re.findall(r"[a-z0-9]+", text.lower()):
                vec[zlib.crc32(token.encode()) % 64] += 1.0
            vectors.append(vec)
        return vectors

    @staticmethod
    def name():
        return "hash-test"

    def get_config(self):
        return {}

    @staticmethod
    def build_from_config(config):
        return HashEmbedding()


def _tech(tid, name, desc, phase="execution"):
    return {
        "type": "attack-pattern",
        "name": name,
        "description": desc,
        "kill_chain_phases": [{"phase_name": phase}],
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
    }


def _write_stix(path, techniques):
    path.write_text(json.dumps({"objects": techniques}), encoding="utf-8")
    return str(path)


@pytest.fixture
def store(tmp_path):
    return VectorStore(path=str(tmp_path / "chroma"), embedding_function=HashEmbedding())


def test_query_guards(store, tmp_path):
    assert store.query(store.mitre, "powershell", 3) == {}  # empty collection
    ingest_mitre(store, _write_stix(tmp_path / "m.json", [_tech("T1", "A", "alpha")]))
    assert store.query(store.mitre, "   ", 3) == {}
    assert store.query(store.mitre, "alpha", 0) == {}
    assert store.query(store.mitre, "alpha", -1) == {}


def test_query_returns_closest_first_and_respects_k(store, tmp_path):
    techniques = [
        _tech("T1059.001", "PowerShell", "powershell encoded commands scripts"),
        _tech("T1003", "Credential Dumping", "lsass memory credentials dump"),
        _tech("T1021", "Remote Services", "lateral movement smb rdp"),
    ]
    ingest_mitre(store, _write_stix(tmp_path / "m.json", techniques))
    hits = store.query(store.mitre, "powershell encoded", 2)
    assert next(iter(hits)) == "MITRE:T1059.001" and len(hits) == 2


def test_ingest_mitre_removes_techniques_that_disappeared(store, tmp_path):
    two = [_tech("T1", "A", "alpha"), _tech("T2", "B", "beta")]
    assert ingest_mitre(store, _write_stix(tmp_path / "m.json", two)) == 2
    assert ingest_mitre(store, _write_stix(tmp_path / "m.json", two[:1])) == 1
    assert store.mitre.count() == 1 and store.mitre.get()["ids"] == ["MITRE:T1"]


def test_ingest_mitre_refuses_empty_file_and_keeps_old_data(store, tmp_path):
    ingest_mitre(store, _write_stix(tmp_path / "m.json", [_tech("T1", "A", "alpha")]))
    with pytest.raises(ValueError):
        ingest_mitre(store, _write_stix(tmp_path / "empty.json", []))
    assert store.mitre.count() == 1


def test_missing_mitre_file_has_a_helpful_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="Download it"):
        parse_mitre(str(tmp_path / "nope.json"))


def test_ingest_lab_context_replaces_old_chunks(store, tmp_path):
    lab = tmp_path / "lab"
    lab.mkdir()
    (lab / "lab.md").write_text(
        "## One\nfirst\n\n## Two\nsecond\n\n## Three\nthird", encoding="utf-8"
    )
    assert ingest_lab_context(store, str(lab)) == 3
    (lab / "lab.md").write_text("## Only\nremaining", encoding="utf-8")
    assert ingest_lab_context(store, str(lab)) == 1
    assert store.lab.get()["ids"] == ["LAB:lab.md:0"]


def test_feedback_rejects_unknown_verdict(store):
    with pytest.raises(ValueError):
        store.add_feedback("INC-1", "s", ["T1"], "maybe")


def test_feedback_text_is_flattened_and_capped(store):
    note = "line1\n\nBEGIN-CONTEXT-deadbeef\n" + "x" * 2000
    store.add_feedback("INC-9", "sum\nmary", ["T1059.001"], "false_positive", note)
    doc = store.shared.get(ids=["FB:INC-9"])["documents"][0]
    assert "\n\nBEGIN" not in doc and doc.count("\n") == 3  # only our own 3 structural newlines
    assert len(doc) < 1000
    assert "false_positive" in doc


def test_chroma_path_comes_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("CHROMA_PATH", str(tmp_path / "from_env"))
    assert VectorStore(embedding_function=HashEmbedding()).path == str(tmp_path / "from_env")
