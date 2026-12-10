"""
scripts/build_baseline.py

Builds the benign baseline from one or more ATTACK-FREE runs (same lab, benign activity only,
no attack). Each run goes through the same normalisation as the pipeline; the fingerprints of
every process start ("program + command line") are counted, merged, and saved to
verdict/layer1_perception/benign_baseline_fingerprints.json.

USAGE (repo root, venv active):
    python scripts\\build_baseline.py <events.jsonl> [<more-events.jsonl> ...] [label]

Every argument that is an existing file is a baseline run; the first argument that is not a
file is used as the label stored in the output (optional).

Rules of use:
  * a baseline run must NOT be the run you evaluate on (use a different run);
  * it must contain no attack activity;
  * the output file contains no tool names, only behaviour fingerprints.
"""
import json
import os
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from verdict.layer1_perception.preprocessor import (
    DEFAULT_BASELINE,
    build_baseline_fingerprints,
    ensure_unique_event_ids,
    load_field_map,
    load_jsonl,
    normalize,
)

# --- colours (blue = the parts to look at). Off when output is redirected or NO_COLOR is set. ---
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if USE_COLOR and os.name == "nt":
    os.system("")          # switches on ANSI colour support in Windows consoles
_BLUE, _BOLD, _RESET = "\033[94m", "\033[1m", "\033[0m"


def blue(text) -> str:
    return f"{_BOLD}{_BLUE}{text}{_RESET}" if USE_COLOR else str(text)



def main():
    args = sys.argv[1:]
    sources = [Path(a) for a in args if Path(a).is_file()]
    labels = [a for a in args if not Path(a).is_file()]
    if not sources:
        print(__doc__)
        sys.exit(1)
    label = labels[0] if labels else "+".join(p.parent.parent.name for p in sources)

    fm = load_field_map()
    counts = {}
    all_events = []
    per_run = []
    for src in sources:
        events = [normalize(r, fm) for r in load_jsonl(src)]
        ensure_unique_event_ids(events)
        c = build_baseline_fingerprints(events)
        for fp, n in c.items():
            counts[fp] = counts.get(fp, 0) + n
        times = sorted(e.ts for e in events if e.ts)
        per_run.append({"file": str(src), "events": len(events), "process_starts": sum(c.values()),
                        "distinct": len(c), "time_range": [times[0], times[-1]] if times else None})
        all_events.extend(events)

    high = [e for e in all_events if e.rule_level is not None and e.rule_level >= 10]
    out = {
        "version": 2,
        "source_run": label,
        "runs": per_run,
        "source_events": len(all_events),
        "process_starts": sum(counts.values()),
        "fingerprints": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
    }
    DEFAULT_BASELINE.write_text(json.dumps(out, indent=2), encoding="utf-8")

    for r in per_run:
        print(f"Run: {r['file']}\n     events={r['events']}  process starts={r['process_starts']}  "
              f"distinct={r['distinct']}  {r['time_range']}")
    print(blue(f"\nTotal baseline events     : {len(all_events)}"))
    print(blue(f"Process starts            : {sum(counts.values())}"))
    print(blue(f"Distinct fingerprints     : {len(counts)}  (merged across runs)"))
    print(f"Seen only once            : {sum(1 for c in counts.values() if c == 1)}")
    print(f"High-severity (>=10) events in baseline: {len(high)} "
          f"(these are never flagged as noise, whatever the baseline says)")
    print("\nMost common fingerprints:")
    for fp, c in Counter(counts).most_common(10):
        print(f"  {c:<6} {fp[:110]}")
    print(blue(f"\nWritten to: {DEFAULT_BASELINE}"))


if __name__ == "__main__":
    main()
