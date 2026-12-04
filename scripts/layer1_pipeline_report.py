"""
scripts/layer1_pipeline_report.py

Runs the full Layer 1 pipeline (normalize -> safety override -> noise
rules -> grouping) on a real events.jsonl file and prints a summary
report, plus dumps the full results to JSON files you can open and
inspect by hand.

USAGE (from the repo root, with your venv active):
    python scripts\\layer1_pipeline_report.py fixtures\\apt29-run\\sanitized\\events.jsonl [output-folder]

If [output-folder] is given, the two result files are written there (created if
needed); otherwise they are written next to the input file.

WHAT IT PRODUCES:
    1. A printed report: protection check (hard vs soft), counts, noise %,
       breakdown by source, what the 'unknown' events are, GHOSTS check,
       grouping (old time mode vs new entity mode), the biggest groups.
    2. Two output files next to the input, for manual inspection:
       - <name>.normalized.json   (every NormalizedEvent, as JSON)
       - <name>.groups.json       (every IncidentGroup, as JSON)
    3. A few sample events per source/kind to eyeball field extraction.

The output JSON files are derived analysis output. Do NOT commit them.
This script never reads CALDERA ground truth.
"""

import json
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from verdict.layer1_perception.preprocessor import (  # noqa: E402
    normalize, apply_safety_override, apply_noise_rules, group_events,
    load_field_map, load_noise_rules, MITRE_PROTECTION_MIN_LEVEL, _get_path,
    ensure_unique_event_ids,
)

GHOSTS_MARKERS = ("ghosts.exe", "selenium-manager.exe", "deskapp")


def load_jsonl(path: Path):
    text = path.read_text(encoding="utf-8-sig")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def is_ghosts_event(ev) -> bool:
    for val in (ev.process_name, ev.parent_process_name, ev.command_line):
        if val and any(marker in val.lower() for marker in GHOSTS_MARKERS):
            return True
    return False


def short_list(items, n=10):
    items = list(items or [])
    return items[:n] + ([f"... (+{len(items) - n} more)"] if len(items) > n else [])


def main():
    if len(sys.argv) not in (2, 3):
        print("Usage: python scripts/layer1_pipeline_report.py <path-to-events.jsonl> [output-folder]")
        sys.exit(1)

    events_path = Path(sys.argv[1])
    if not events_path.exists():
        print(f"File not found: {events_path}")
        sys.exit(1)

    print(f"Loading {events_path} ...")
    raw_events = load_jsonl(events_path)
    print(f"Loaded {len(raw_events)} raw events.\n")

    field_map = load_field_map()
    rules = load_noise_rules()
    normalized = [normalize(r, field_map) for r in raw_events]
    apply_safety_override(normalized)

    # --- Data sanity checks ------------------------------------------------
    print("=" * 60)
    print("DATA SANITY CHECKS")
    print("=" * 60)
    id_counts = Counter(e.event_id for e in normalized)
    dup_ids = sum(1 for v in id_counts.values() if v > 1)
    print(f"event_id unique: {len(id_counts)} of {len(normalized)}  (ids used more than once: {dup_ids})")
    if dup_ids:
        renamed = ensure_unique_event_ids(normalized)
        print(f"  >>> Wazuh ids repeat; made event_id unique by suffixing {renamed} repeats (#1, #2, ...). raw_ref keeps the original.")
    sample_path = next((e.process_name for e in normalized if e.process_name and "windows" in e.process_name.lower()), None)
    print(f"sample process_name repr: {sample_path!r}")
    if sample_path and "\\\\" in sample_path:
        print("  >>> still doubled after cleaning: check the raw line; _clean_win_text did not catch this shape.")

    # --- Safety override ------------------------------------------------------
    protected = [e for e in normalized if getattr(e, "_protected", False)]
    hard = [e for e in normalized if getattr(e, "_hard_protected", False)]
    print("\n" + "=" * 60)
    print("SAFETY OVERRIDE PROTECTION CHECK (runs BEFORE noise rules)")
    print("=" * 60)
    print(f"Total events                    : {len(normalized)}")
    print(f"Protected (any reason)          : {len(protected)} ({len(protected)/len(normalized)*100:.1f}%)")
    print(f"  HARD protected (never flaggable): {len(hard)}")
    print(f"  SOFT only (near MITRE alert)    : {len(protected) - len(hard)}  <- rules with override_soft_protection can flag these")
    reason_counts = Counter()
    for e in protected:
        for r in getattr(e, "_protected_reasons", []):
            reason_counts[r] += 1
    for reason, count in reason_counts.most_common():
        print(f"  {reason:<28} {count}")

    levels = Counter(e.rule_level for e in normalized if e.rule_level is not None)
    print("\nrule_level histogram:")
    for level, count in sorted(levels.items(), reverse=True):
        print(f"  level {level:<4} {count}")
    print(f"  (no rule_level at all: {sum(1 for e in normalized if e.rule_level is None)})")
    anchors = sum(1 for e in normalized if e.rule_level is not None and e.rule_level >= MITRE_PROTECTION_MIN_LEVEL and e.mitre_ids)
    print(f"  MITRE_PROTECTION_MIN_LEVEL={MITRE_PROTECTION_MIN_LEVEL}; events anchoring a protection window: {anchors}")

    apply_noise_rules(normalized, rules)
    noise_events = [e for e in normalized if e.is_noise]

    total = len(normalized)
    noise_count = len(noise_events)
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Total normalized events : {total}")
    print(f"Flagged as noise        : {noise_count} ({noise_count/total*100:.1f}%)")
    print(f"Kept (non-noise)        : {total - noise_count}")

    print("\nBy source_type:")
    by_source = Counter(e.source_type for e in normalized)
    noise_by_source = Counter(e.source_type for e in noise_events)
    for source, count in by_source.most_common():
        noisy = noise_by_source.get(source, 0)
        print(f"  {source:<18} total={count:<6} noise={noisy:<6} ({noisy/count*100:.1f}%)")

    print("\nBy event_kind:")
    for kind, count in Counter((e.source_type, e.event_kind) for e in normalized).most_common():
        print(f"  {kind[0]:<18} {kind[1]:<22} {count}")

    # --- Unknown events: what are they? --------------------------------------
    unknown_idx = [i for i, e in enumerate(normalized) if e.source_type == "unknown" or e.event_kind == "unknown"]
    print(f"\nEvents with unknown source_type or event_kind: {len(unknown_idx)}")
    if unknown_idx:
        c = Counter()
        for i in unknown_idx:
            r = raw_events[i]
            c[(normalized[i].source_type,
               _get_path(r, "data.win.system.providerName"),
               _get_path(r, "data.win.system.eventID"))] += 1
        print("  top (source_type, provider, eventID) among them:")
        for k, v in c.most_common(12):
            print(f"    {v:<6} {k}")

    print("\nNoise reasons breakdown:")
    for reason, count in Counter(e.noise_reason for e in noise_events).most_common():
        print(f"  {count:<6} {reason}")

    # --- GHOSTS ---------------------------------------------------------------
    ghosts_events = [e for e in normalized if is_ghosts_event(e)]
    ghosts_flagged = sum(1 for e in ghosts_events if e.is_noise)
    print("\n" + "=" * 60)
    print("GHOSTS CHECK")
    print("=" * 60)
    print(f"Events matching GHOSTS process markers : {len(ghosts_events)}")
    print(f"  flagged as noise                      : {ghosts_flagged}")
    print(f"  NOT flagged                           : {len(ghosts_events) - ghosts_flagged}")
    print(f"Total flagged by lineage rule (incl. descendants): "
          f"{sum(1 for e in noise_events if (e.noise_reason or '').startswith('benign-automation'))}")

    # --- Grouping -------------------------------------------------------------
    groups_time = group_events(normalized, noise_events, mode="time")
    groups = group_events(normalized, noise_events, mode="entity")
    print("\n" + "=" * 60)
    print("GROUPING")
    print("=" * 60)
    print(f"mode='time'   (old, 5-minute gap chaining): {len(groups_time)} group(s)")
    print(f"mode='entity' (new, used by run_pipeline) : {len(groups)} group(s)")
    if groups:
        sizes = sorted((len(g.event_ids) for g in groups), reverse=True)
        print(f"Entity group sizes: min={sizes[-1]} max={sizes[0]} median={sizes[len(sizes)//2]}; "
              f"groups of size 1: {sum(1 for s in sizes if s == 1)}")
        by_id = {e.event_id: e for e in normalized}
        print("\nLargest 8 groups:")
        for g in sorted(groups, key=lambda g: len(g.event_ids), reverse=True)[:8]:
            names = Counter()
            for eid in g.event_ids:
                ev = by_id.get(eid)
                if ev and ev.process_name:
                    names[ev.process_name.replace("\\\\", "\\").split("\\")[-1]] += 1
            print(f"  {g.group_id}  events={len(g.event_ids):<5} {g.start_ts} -> {g.end_ts}")
            print(f"      top processes: {names.most_common(4)}")
            print(f"      users: {short_list(g.shared_entities.get('users'), 5)}")
            print(f"      ips (first 5): {short_list(g.shared_entities.get('ips'), 5)}")

    # --- Samples --------------------------------------------------------------
    print("\n" + "=" * 60)
    print("SAMPLE EVENTS (check these by eye against the raw file)")
    print("=" * 60)
    seen_kinds = set()
    for e in normalized:
        key = (e.source_type, e.event_kind)
        if key in seen_kinds or e.source_type == "unknown":
            continue
        seen_kinds.add(key)
        print(f"\n[{e.source_type} / {e.event_kind}]  event_id={e.event_id}")
        print(f"  ts={e.ts}  host={e.host}  user={e.user}")
        print(f"  process_name={e.process_name}  process_id={e.process_id}  target={e.target_process_name}")
        print(f"  parent_process_name={e.parent_process_name}  parent_process_id={e.parent_process_id}")
        print(f"  command_line={(e.command_line or '')[:120]}")
        print(f"  src_ip={e.src_ip} dest_ip={e.dest_ip} dest_port={e.dest_port}")
        if len(seen_kinds) >= 10:
            break

    out_dir = Path(sys.argv[2]) if len(sys.argv) == 3 else events_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    norm_out = out_dir / (events_path.stem + ".normalized.json")
    groups_out = out_dir / (events_path.stem + ".groups.json")
    with open(norm_out, "w", encoding="utf-8") as f:
        json.dump([e.to_dict() for e in normalized], f, indent=2, default=str)
    with open(groups_out, "w", encoding="utf-8") as f:
        json.dump([g.to_dict() for g in groups], f, indent=2, default=str)

    print(f"\nFull normalized events written to: {norm_out}")
    print(f"Full incident groups written to:   {groups_out}")
    print("(Open these in VS Code to inspect in detail. Do not commit them.)")


if __name__ == "__main__":
    main()
