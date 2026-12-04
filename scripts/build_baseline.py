"""
scripts/build_baseline.py

Builds the benign baseline from an ATTACK-FREE run (same lab, benign activity only,
no CALDERA). It runs the run through the same normalisation as the pipeline and
saves the fingerprints of every process start ("program + command line") to
verdict/layer1_perception/benign_baseline_fingerprints.json.

USAGE (repo root, venv active):
    python scripts\\build_baseline.py <path-to-baseline-events.jsonl> [run-name]

Rules of use:
  * the baseline run must NOT be the run you evaluate on (use a different run);
  * it must contain no attack activity;
  * the output file contains no tool names, only behaviour fingerprints.
"""
import json
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from verdict.layer1_perception.preprocessor import (  # noqa: E402
    normalize, ensure_unique_event_ids, load_field_map, build_baseline_fingerprints,
    DEFAULT_BASELINE,
)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    src = Path(sys.argv[1])
    run_name = sys.argv[2] if len(sys.argv) > 2 else src.parent.parent.name
    raw = [json.loads(l) for l in src.read_text(encoding="utf-8-sig").splitlines() if l.strip()]
    fm = load_field_map()
    events = [normalize(r, fm) for r in raw]
    ensure_unique_event_ids(events)

    counts = build_baseline_fingerprints(events)
    starts = sum(counts.values())
    times = sorted(e.ts for e in events if e.ts)
    high = [e for e in events if e.rule_level is not None and e.rule_level >= 10]

    out = {
        "version": 1,
        "source_run": run_name,
        "source_events": len(events),
        "time_range": [times[0], times[-1]] if times else None,
        "process_starts": starts,
        "fingerprints": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
    }
    DEFAULT_BASELINE.write_text(json.dumps(out, indent=2), encoding="utf-8")

    print(f"Baseline events           : {len(events)}  ({times[0]} -> {times[-1]})")
    print(f"Process starts            : {starts}")
    print(f"Distinct fingerprints     : {len(counts)}")
    print(f"Seen only once            : {sum(1 for c in counts.values() if c == 1)}")
    print(f"High-severity (>=10) events in baseline: {len(high)} "
          f"(these are never flagged as noise, whatever the baseline says)")
    print("\nMost common fingerprints:")
    for fp, c in Counter(counts).most_common(10):
        print(f"  {c:<6} {fp[:110]}")
    print(f"\nWritten to: {DEFAULT_BASELINE}")


if __name__ == "__main__":
    main()
