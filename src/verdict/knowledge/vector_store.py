import os
import time
from pathlib import Path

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
        doc = (
            f"Past incident {incident_id}: {summary}\n"
            f"TTPs: {', '.join(ttps)}\n"
            f"Analyst verdict: {analyst_verdict}\nNote: {analyst_note}"
        )
        self.upsert(
            self.shared,
            [f"FB:{incident_id}"],
            [doc],
            [{"verdict": analyst_verdict, "ts": int(time.time())}],
        )
