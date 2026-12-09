"""Select a real grouped incident with Farah's code, without LLM or ground truth.

The caller authorizes a single host and explicit bounded UTC window. Refuse
partial retrieval rather than silently grouping a truncated initial incident.
The JSON manifest contains canonical evidence IDs and grouping metadata only.
"""

import argparse
import json
from pathlib import Path

from nona_perception_check import configure_paths


def group_incident(db, host, start, end):
    from verdict.layer1_perception.preprocessor import group_events

    from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
    from verdict.layer1_perception.perception_adapter import normalize_rows
    from verdict.layer1_perception.strict_query_guard import normalize_time

    path = Path(db).resolve(strict=True)
    if path.name.casefold() == 'evaluation.db':
        raise ValueError('Ground truth is not an allowed input')
    host = host.strip().lower()
    start, end = normalize_time(start), normalize_time(end)
    store = TargetedEvidenceStore(path, {host}, start, end)
    result = store.retrieve({'tool': 'get_events', 'host': host, 'start': start,
                             'end': end, 'source': 'wazuh', 'limit': 200})
    if result['status'] != 'success' or result['matched_count'] != result['returned_count']:
        raise ValueError('No complete initial window; choose a smaller window with evidence')
    rows = result['events']
    events = normalize_rows(rows)
    noise = [ev for ev in events if ev.is_noise]
    groups = group_events(events, noise_events=noise, mode='entity')
    by_id = {ev.event_id: ev for ev in events}
    if not groups:
        raise ValueError('No group found in the selected window')

    def rank(group):
        severity = max((by_id[eid].rule_level or 0 for eid in group.event_ids), default=0)
        return (-severity, -len(group.event_ids), group.group_id)

    selected = min(groups, key=rank)
    ids = list(selected.event_ids)
    if not ids or len(ids) != len(set(ids)) or not set(ids) <= by_id.keys():
        raise ValueError('Invalid group references')
    return {'diagnostic': 'fixed-window, actual entity grouping; no external API',
            'host': host, 'window_start': start, 'window_end': end,
            'source': 'wazuh', 'input_count': len(rows), 'noise_count': len(noise),
            'group_count': len(groups), 'incident_id': selected.group_id,
            'hosts': list(selected.hosts), 'event_ids': ids,
            'start_ts': selected.start_ts, 'end_ts': selected.end_ts,
            'group_reason': selected.group_reason, 'max_rule_level': -rank(selected)[0],
            'selection_policy': 'highest rule level, then group size, then stable group ID'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('db', type=Path)
    parser.add_argument('--team-root', required=True, type=Path)
    parser.add_argument('--host', required=True)
    parser.add_argument('--start', required=True)
    parser.add_argument('--end', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if args.output.suffix.lower() != '.json' or args.output.resolve() == args.db.resolve():
        parser.error('Use a separate JSON output file')
    configure_paths(args.team_root)
    result = group_incident(args.db, args.host, args.start, args.end)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print('Input events:', result['input_count'])
    print('Noise flagged:', result['noise_count'])
    print('Groups:', result['group_count'])
    print('Selected incident:', result['incident_id'])
    print('Canonical event IDs:', len(result['event_ids']))
    print('Maximum rule level:', result['max_rule_level'])
    print('Output:', args.output)
    print('REAL GROUPED INCIDENT CHECK PASSED')


if __name__ == '__main__':
    main()
