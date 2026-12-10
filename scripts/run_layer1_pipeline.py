"""Unified offline/authorized Stage A -> B -> NOna -> C Layer 1 runner."""

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from verdict.common.serialization import atomic_write_text, dumps_strict
from verdict.perception.orchestrator import Layer1Orchestrator


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("db", type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--inventory-policy", required=True, type=Path)
    parser.add_argument("--hosts", nargs="+", required=True)
    parser.add_argument("--start", required=True)
    parser.add_argument("--end", required=True)
    parser.add_argument("--group-id")
    parser.add_argument("--incident-id")
    parser.add_argument("--missing-evidence", action="append", default=[], dest="missing_evidence")
    parser.add_argument("--ttp-hint", action="append", default=[], dest="ttp_hints")
    parser.add_argument("--chroma")
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--include-raw-payloads",
        action="store_true",
        help="Include secret-redacted raw event payloads in the output",
    )
    parser.add_argument(
        "--allow-external",
        action="store_true",
        help="Authorize external LLM enrichment, query planning, and semantic gap reassessment",
    )
    parser.add_argument("--max-iterations", type=int, default=3)
    args = parser.parse_args()

    llm = None
    planner_client = None
    if args.allow_external:
        from verdict.layer1_perception.shared_planner_client import build_shared_client

        planner_client = build_shared_client()
        llm = planner_client

    orchestrator = Layer1Orchestrator(
        db=args.db,
        manifest=args.manifest,
        inventory_policy=args.inventory_policy,
        authorized_hosts=args.hosts,
        start=args.start,
        end=args.end,
        incident_id=args.incident_id,
        group_id=args.group_id,
        missing_evidence=args.missing_evidence,
        ttp_hints=args.ttp_hints,
        allow_external=args.allow_external,
        chroma_path=args.chroma,
        llm=llm,
        planner_client=planner_client,
        max_iterations=args.max_iterations,
        include_raw_payloads=args.include_raw_payloads,
    )
    result = orchestrator.run()
    rendered = dumps_strict(result)
    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
