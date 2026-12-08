"""Opt-in real API smoke using synthetic telemetry only (never the lab DB)."""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shared-src", required=True, type=Path)
    parser.add_argument("--allow-external", action="store_true")
    args = parser.parse_args()
    if not args.allow_external:
        parser.error("Explicit permission for a synthetic external API test is required")
    own_src = Path(__file__).resolve().parents[1] / "src"
    shared_src = args.shared_src.resolve()
    if not (shared_src / "verdict/common/llm_client.py").is_file():
        parser.error("Shared client source not found")
    sys.path.insert(0, str(own_src))
    import verdict

    # Use the isolated reviewed worktree for shared modules, without merging branches.
    verdict.__path__ = [str(own_src / "verdict"), str(shared_src / "verdict")]
    from verdict.layer1_perception.evidence_collector import EvidenceCollector
    from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
    from verdict.layer1_perception.shared_planner_client import build_shared_client

    client = build_shared_client()
    start = "2026-01-01T10:00:00.000000Z"
    end = "2026-01-01T10:01:00.000000Z"
    seed = {"event_id": "synthetic-seed", "source": "wazuh", "host": "demo-host",
            "timestamp": start, "payload": json.dumps({"data": {"event_type": "dns"}})}
    alert = {**seed, "event_id": "synthetic-alert", "payload": json.dumps({"rule": {"level": 12}})}
    with TemporaryDirectory() as temp:
        path = Path(temp) / "synthetic.db"
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("CREATE TABLE raw_events(event_id TEXT PRIMARY KEY, source TEXT, host TEXT, "
                         "timestamp TEXT, payload TEXT)")
            conn.executemany("INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
                             [tuple(row[k] for k in ("event_id", "source", "host", "timestamp", "payload"))
                              for row in (seed, alert)])
        store = TargetedEvidenceStore(path, {"demo-host"}, start, end)
        collector = EvidenceCollector(store, "synthetic-smoke", ["demo-host"], start, end,
                                      initial_events=[seed], client=client, allow_external_planner=True,
                                      planner_budget=2, max_plan_steps=2)
        result = collector.collect_raw("synthetic-smoke", ["demo-host"],
                                       ["Need high severity security evidence"], 1)
        print("Provider:", client.client.provider, "Model:", client.client.model)
        print("Provider usage:", result["planner_usage"])
        print("Audit:", [(a["method"], a["status"]) for a in result["audit"]])
        print("New records:", len(result["raw_events"]))
        print("Unresolved gaps:", result["remaining_missing_evidence"])
        api_called = result["planner_usage"]["calls"] > 0
        llm_retrieved = any(a["method"] == "llm" and a.get("returned_count", 0) > 0 for a in result["audit"])
        if not api_called or not llm_retrieved or result["resolved_gaps"]:
            print("SMOKE NOT VERIFIED: provider call or LLM retrieval did not meet the acceptance criteria")
            return 1
        print("SYNTHETIC SHARED LLM SMOKE PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
