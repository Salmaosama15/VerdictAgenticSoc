"""Unified offline/authorized Stage A -> B -> NOna -> C Layer 1 runner."""

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from verdict.common.serialization import atomic_write_text, dumps_strict
from verdict.perception.orchestrator import Layer1Orchestrator

_TTP_HINT_PATTERN = re.compile(r"T\d{4}(?:\.\d{3})?")


def _parse_ttp_hint(value: str) -> str:
    """Validate a CLI ATT&CK technique ID and normalize its case."""
    normalized = value.strip().upper()
    if not _TTP_HINT_PATTERN.fullmatch(normalized):
        raise argparse.ArgumentTypeError(
            "TTP hints must match T1234 or T1234.001"
        )
    return normalized


def _parse_missing_evidence(value: str) -> str:
    """Validate and normalize one CLI evidence gap."""
    normalized = value.strip()
    if not normalized:
        raise argparse.ArgumentTypeError("Missing-evidence entries cannot be empty")
    if len(normalized) > 1024:
        raise argparse.ArgumentTypeError("Missing-evidence entries cannot exceed 1024 characters")
    return normalized


def _parse_max_iterations(value: str) -> int:
    """Restrict the CLI collection loop to the documented bounded range."""
    try:
        iterations = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("max iterations must be an integer from 0 to 10") from exc
    if not 0 <= iterations <= 10:
        raise argparse.ArgumentTypeError("max iterations must be between 0 and 10")
    return iterations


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
    parser.add_argument(
        "--missing-evidence",
        action="append",
        default=[],
        dest="missing_evidence",
        type=_parse_missing_evidence,
        help="Add a non-empty evidence gap (max 1024 characters); merges with Stage B gaps",
    )
    parser.add_argument(
        "--ttp-hint",
        action="append",
        default=[],
        dest="ttp_hints",
        type=_parse_ttp_hint,
        help="Add an ATT&CK ID (T1234 or T1234.001); merges with Stage B hints",
    )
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
    parser.add_argument(
        "--allow-empty-rag",
        action="store_true",
        help="Permit external enrichment when MITRE or lab RAG collections are empty",
    )
    parser.add_argument(
        "--max-iterations",
        type=_parse_max_iterations,
        default=3,
        help="Maximum adaptive collection iterations (0-10; default: 3)",
    )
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
        allow_empty_rag=args.allow_empty_rag,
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
