import json
import re
from pathlib import Path

from verdict.knowledge.vector_store import VectorStore

MITRE_PATH = "data/mitre/enterprise-attack.json"  # relative to the repo root (run from there)
LAB_DIR = "data/lab_context"
MITRE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)


def parse_mitre(stix_path: str = MITRE_PATH):
    path = Path(stix_path)
    if not path.is_file():
        raise FileNotFoundError(f"MITRE STIX file not found: {path}. Download it from {MITRE_URL}")
    bundle = json.loads(path.read_text(encoding="utf-8"))
    ids, docs, metas = [], [], []
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next(
            (r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not ext:
            continue
        tid = ext["external_id"]
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", [])]
        text = (
            f"{tid} {o['name']}\nTactics: {', '.join(tactics)}\n"
            f"{o.get('description', '')[:1500]}\n"
            f"Detection: {o.get('x_mitre_detection', '')[:500]}"
        )
        ids.append(f"MITRE:{tid}")
        docs.append(text)
        metas.append({"technique_id": tid, "name": o["name"], "tactics": ",".join(tactics)})
    return ids, docs, metas


def ingest_mitre(store: VectorStore, stix_path: str = MITRE_PATH) -> int:
    ids, docs, metas = parse_mitre(stix_path)
    if not ids:  # never wipe a good store because of a wrong or empty file
        raise ValueError(f"No ATT&CK techniques found in {stix_path}")
    store.upsert(store.mitre, ids, docs, metas)
    keep = set(ids)
    stale = [i for i in store.mitre.get()["ids"] if i not in keep]  # revoked/removed techniques
    if stale:
        store.mitre.delete(ids=stale)
    return len(ids)


def ingest_lab_context(store: VectorStore, folder: str = LAB_DIR) -> int:
    ids, docs, metas = [], [], []
    for path in sorted(Path(folder).glob("*.md")):
        chunks = [
            c.strip() for c in re.split(r"(?m)^## ", path.read_text(encoding="utf-8")) if c.strip()
        ]
        for i, chunk in enumerate(chunks):
            ids.append(f"LAB:{path.name}:{i}")
            docs.append(chunk)
            metas.append({"file": path.name})
    existing = store.lab.get()["ids"]  # wipe old chunks so deleted sections disappear
    if existing:
        store.lab.delete(ids=existing)
    store.upsert(store.lab, ids, docs, metas)
    return len(ids)


if __name__ == "__main__":
    s = VectorStore()
    print("MITRE techniques:", ingest_mitre(s))
    print("Lab chunks:", ingest_lab_context(s))
