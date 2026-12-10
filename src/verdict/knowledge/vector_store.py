import os
import time
import uuid
from pathlib import Path

import chromadb
from dotenv import load_dotenv

from verdict.perception.schemas import FeedbackRecord

load_dotenv()  # so CHROMA_PATH from .env is honoured even if this module is imported first

DEFAULT_PATH = "data/chroma"
VALID_VERDICTS = ("true_positive", "false_positive", "partial")
FEEDBACK_CAP = 500  # max chars of any analyst-supplied field stored in the shared store


def _clean(text, cap: int = FEEDBACK_CAP) -> str:
    """One line, capped. Analyst text ends up inside LLM prompts, so keep it small and flat."""
    return " ".join(str(text).split())[:cap]


class VectorStore:
    """ChromaDB with 3 collections: MITRE ATT&CK, lab context, shared store (analyst feedback).

    `embedding_function` is optional. Default = Chroma's built-in MiniLM model (downloaded once,
    then local). Pass your own for offline/air-gapped runs or fast tests.
    """

    def __init__(self, path: str | None = None, embedding_function=None):
        self.path = path or os.getenv("CHROMA_PATH") or DEFAULT_PATH
        Path(self.path).mkdir(parents=True, exist_ok=True)
        self.db = chromadb.PersistentClient(path=self.path)
        meta = {"hnsw:space": "cosine"}
        extra = {"embedding_function": embedding_function} if embedding_function else {}
        self.mitre = self.db.get_or_create_collection("mitre_attack", metadata=meta, **extra)
        self.lab = self.db.get_or_create_collection("lab_context", metadata=meta, **extra)
        self.shared = self.db.get_or_create_collection("shared_store", metadata=meta, **extra)
        self._feedback_log: list[FeedbackRecord] = []

    @staticmethod
    def upsert(collection, ids, documents, metadatas, batch: int = 500) -> None:
        for i in range(0, len(ids), batch):
            collection.upsert(
                ids=ids[i : i + batch],
                documents=documents[i : i + batch],
                metadatas=metadatas[i : i + batch],
            )

    @staticmethod
    def query(collection, text: str, k: int) -> dict[str, str]:
        """Return {id: document} for the k closest documents (most relevant first)."""
        if k <= 0 or not text or not text.strip():
            return {}
        count = collection.count()
        if count == 0:
            return {}
        res = collection.query(query_texts=[text], n_results=min(k, count))
        ids = (res.get("ids") or [[]])[0]
        docs = (res.get("documents") or [[]])[0]
        return {i: d for i, d in zip(ids, docs) if d}

    def add_feedback(
        self,
        incident_id: str,
        summary: str,
        ttps: list[str],
        analyst_verdict: str,
        analyst_note: str = "",
    ) -> None:
        """analyst_verdict: 'true_positive' | 'false_positive' | 'partial'. Called by the feedback handler."""
        if analyst_verdict not in VALID_VERDICTS:
            raise ValueError(
                f"analyst_verdict must be one of {VALID_VERDICTS}, got {analyst_verdict!r}"
            )
        self.record_feedback(
            FeedbackRecord(
                incident_id=incident_id,
                feedback_type="analyst_review",
                verdict=analyst_verdict,
                notes=f"{_clean(summary)}; {_clean(analyst_note)}"
                if analyst_note
                else _clean(summary),
                confirmed_techniques=ttps,
            )
        )

    def record_feedback(self, record: FeedbackRecord) -> None:
        """Persist one feedback record and update local state only after persistence succeeds."""
        incident_id = _clean(record.incident_id, 80)
        verdict = _clean(record.verdict, 80).lower()
        if not incident_id:
            raise ValueError("Feedback incident_id cannot be empty")
        if record.feedback_type not in ("analyst_review", "verification"):
            raise ValueError("Invalid feedback type")
        if not verdict:
            raise ValueError("Feedback verdict cannot be empty")
        if record.feedback_type == "analyst_review" and verdict not in VALID_VERDICTS:
            raise ValueError(
                f"analyst_review verdict must be one of {VALID_VERDICTS}, got {verdict!r}"
            )

        techniques = sorted(
            {
                value.strip().upper()
                for value in record.confirmed_techniques
                if isinstance(value, str) and value.strip()
            }
        )
        base_id = f"FB:{_clean(incident_id, 80)}"
        existing_ids = set((self.shared.get() or {}).get("ids") or [])
        feedback_id = (
            base_id if base_id not in existing_ids else f"{base_id}:{uuid.uuid4().hex}"
        )
        feedback_type = record.feedback_type
        note = _clean(record.notes)
        reviewer = _clean(record.reviewer, 80)
        self.upsert(
            self.shared,
            [feedback_id],
            [
                (
                    f"Past incident {incident_id}: {note}\n"
                    f"TTPs: {', '.join(techniques)}\n"
                    f"Feedback type: {feedback_type}\n"
                    f"Verdict: {verdict}; Reviewer: {reviewer}"
                )
            ],
            [
                {
                    "incident_id": incident_id,
                    "verdict": verdict,
                    "feedback_type": feedback_type,
                    "techniques": ",".join(techniques),
                    "ts": int(time.time()),
                }
            ],
        )
        self._feedback_log.append(record)

    def get_confirmed_techniques(self, incident_id: str | None = None) -> list[str]:
        """Return true-positive confirmed techniques, optionally restricted to one incident."""
        stored = self.shared.get(include=["metadatas"])
        metadatas = stored.get("metadatas") or []
        techniques = []
        seen = set()
        for metadata in metadatas:
            if not isinstance(metadata, dict):
                continue
            if str(metadata.get("verdict", "")).strip().lower() != "true_positive":
                continue
            if metadata.get("feedback_type") != "analyst_review":
                continue
            stored_incident = str(metadata.get("incident_id", "")).strip()
            if incident_id is not None and stored_incident != incident_id:
                continue
            for technique in str(metadata.get("techniques", "")).split(","):
                normalized = technique.strip().upper()
                if normalized and normalized not in seen:
                    seen.add(normalized)
                    techniques.append(normalized)
        return sorted(techniques)
