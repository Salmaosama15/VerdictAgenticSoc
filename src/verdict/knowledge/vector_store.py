import os
import time
from pathlib import Path

import chromadb
from dotenv import load_dotenv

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
        doc = (
            f"Past incident {_clean(incident_id, 80)}: {_clean(summary)}\n"
            f"TTPs: {_clean(', '.join(map(str, ttps)))}\n"
            f"Analyst verdict: {analyst_verdict}\nNote: {_clean(analyst_note)}"
        )
        self.upsert(
            self.shared,
            [f"FB:{incident_id}"],
            [doc],
            [{"verdict": analyst_verdict, "ts": int(time.time())}],
        )
