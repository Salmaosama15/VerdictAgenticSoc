import os
import time
from pathlib import Path
from uuid import uuid4

import chromadb

DEFAULT_PATH = os.getenv("CHROMA_PATH", "data/chroma")


class VectorStore:
    """ChromaDB with 3 collections: MITRE ATT&CK, lab context, shared store (analyst feedback)."""

    def __init__(self, path: str | None = None):
        Path(path or DEFAULT_PATH).mkdir(parents=True, exist_ok=True)
        self.db = chromadb.PersistentClient(path=path or DEFAULT_PATH)
        meta = {"hnsw:space": "cosine"}
        self.mitre = self.db.get_or_create_collection("mitre_attack", metadata=meta)
        self.lab = self.db.get_or_create_collection("lab_context", metadata=meta)
        self.shared = self.db.get_or_create_collection("shared_store", metadata=meta)
        self._feedback_log = []

    def collection_counts(self) -> dict[str, int]:
        """Return readiness counts for the three persisted RAG collections."""
        return {
            "mitre_attack": self.mitre.count(),
            "lab_context": self.lab.count(),
            "shared_store": self.shared.count(),
        }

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
        """Return {id: document} for the k closest documents."""
        if collection.count() == 0 or not text.strip():
            return {}
        res = collection.query(query_texts=[text], n_results=min(k, collection.count()))
        return dict(zip(res["ids"][0], res["documents"][0]))

    def add_feedback(
        self,
        incident_id: str,
        summary: str,
        ttps: list[str],
        analyst_verdict: str,
        analyst_note: str = "",
    ) -> None:
        """analyst_verdict: 'true_positive' | 'false_positive' | 'partial'. Called by the feedback handler."""
        from verdict.perception.schemas import FeedbackRecord

        self.record_feedback(
            FeedbackRecord(
                incident_id=incident_id,
                feedback_type="analyst_review",
                verdict=analyst_verdict,
                notes=f"{summary}; {analyst_note}" if analyst_note else summary,
                confirmed_techniques=ttps,
            )
        )

    def record_feedback(self, record) -> None:
        """Persist one feedback record and update local state only after persistence succeeds."""
        incident_id = record.incident_id.strip()
        verdict = record.verdict.strip().lower()
        if not incident_id:
            raise ValueError("Feedback incident_id cannot be empty")
        if record.feedback_type not in ("analyst_review", "verification"):
            raise ValueError("Invalid feedback type")

        techniques = sorted(
            {str(value).strip().upper() for value in record.confirmed_techniques
             if isinstance(value, str) and str(value).strip()}
        )
        feedback_id = f"FB:{incident_id}:{uuid4().hex}"
        self.upsert(
            self.shared,
            [feedback_id],
            [(
                f"Past incident {incident_id}: {record.notes}\n"
                f"TTPs: {', '.join(techniques)}\n"
                f"Feedback type: {record.feedback_type}\n"
                f"Verdict: {verdict}\n"
                f"Reviewer: {record.reviewer}"
            )],
            [{
                "incident_id": incident_id,
                "verdict": verdict,
                "feedback_type": record.feedback_type,
                "techniques": ",".join(techniques),
                "ts": int(time.time()),
            }],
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
            if metadata.get("verdict", "").strip().lower() != "true_positive":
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
