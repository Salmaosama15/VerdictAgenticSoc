import json
import re
from pathlib import Path

from verdict.knowledge.vector_store import VectorStore

MITRE_PATH = "data/mitre/enterprise-attack.json"
LAB_DIR = "data/lab_context"


def parse_mitre(stix_path: str = MITRE_PATH):
    bundle = json.loads(Path(stix_path).read_text(encoding="utf-8"))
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
    store.upsert(store.mitre, ids, docs, metas)
    return len(ids)


def ingest_lab_context(store: VectorStore, folder: str = LAB_DIR) -> int:
    existing = store.lab.get()["ids"]  # wipe old chunks so deleted sections disappear
    if existing:
        store.lab.delete(ids=existing)
    n = 0
    for path in sorted(Path(folder).glob("*.md")):
        chunks = [
            c.strip() for c in re.split(r"(?m)^## ", path.read_text(encoding="utf-8")) if c.strip()
        ]
        for i, chunk in enumerate(chunks):
            store.upsert(store.lab, [f"LAB:{path.name}:{i}"], [chunk], [{"file": path.name}])
            n += 1
    return n


if __name__ == "__main__":
    s = VectorStore()
    print("MITRE techniques:", ingest_mitre(s))
    print("Lab chunks:", ingest_lab_context(s))
