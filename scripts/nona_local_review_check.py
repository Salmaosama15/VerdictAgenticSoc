"""Review existing incident evidence locally. Never rewrites PerceptionOutput."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from verdict.layer1_perception.local_gap_review import LocalFieldReviewer


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('db', type=Path)
    p.add_argument('--group', required=True, type=Path)
    p.add_argument('--enriched', required=True, type=Path)
    p.add_argument('--perception', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    path = a.db.resolve(strict=True)
    if path.name.casefold() == 'evaluation.db' or a.output.suffix != '.json' or a.output.resolve() in {
        path, a.group.resolve(), a.enriched.resolve(), a.perception.resolve()
    }:
        p.error('Approved telemetry DB and a separate JSON output required')
    group, envelope, output = map(load, (a.group, a.enriched, a.perception))
    e = envelope['enrichment']
    if not group['incident_id'] == envelope['incident_id'] == e['incident_id'] == output['incident_id']:
        p.error('Incident identity mismatch')
    seed = set(group['event_ids'])
    mapping = e['canonical_evidence_map']
    if group['source'] != 'wazuh' or set(mapping.values()) != seed or len(mapping) != len(seed):
        p.error('Invalid source or evidence map')
    audit = [entry for entry in output['audit_trail'] if entry['step'] == 'nona_collection_audit']
    if len(audit) != 1:
        p.error('Missing collection audit')
    new = {eid for iteration in audit[0]['metadata']['iterations'] for eid in iteration['new_event_ids']}
    all_ids = seed | new
    if seed & new or not seed or len(all_ids) > 1200:
        p.error('Invalid evidence scope')
    timeline = {eid for item in output['timeline'] for eid in item['event_ids']}
    if not timeline <= all_ids:
        p.error('Unknown timeline reference')
    by_id = {}
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.row_factory = sqlite3.Row
        for eid in sorted(all_ids):
            row = conn.execute('SELECT event_id,source,host,timestamp,payload FROM raw_events WHERE event_id=?', (eid,)).fetchone()
            if not row or row['source'] != 'wazuh' or row['host'] not in output['hosts']:
                p.error('Out-of-scope evidence reference')
            if eid in seed and (row['host'] != group['host'] or not group['window_start'] <= row['timestamp'] <= group['window_end']):
                p.error('Seed outside initial group scope')
            by_id[eid] = dict(row)
    reviewer = LocalFieldReviewer(group['host'], mapping)
    initial = reviewer.review(e['missing_evidence'], [by_id[eid] for eid in sorted(seed)])
    combined = reviewer.review(e['missing_evidence'], list(by_id.values()))
    report = {'incident_id': group['incident_id'], 'initial_events': len(seed), 'new_events': len(new),
              'initial_review': initial, 'combined_review': combined,
              'note': 'Local field review only. Original Perception output and unresolved gaps unchanged.'}
    a.output.write_text(json.dumps(report, indent=2), encoding='utf-8')
    print('Initial/new:', len(seed), len(new))
    for i, gap in enumerate(e['missing_evidence'], 1):
        print(f'Gap {i}: {initial[gap]["status"]} -> {combined[gap]["status"]}; '
              f'combined evidence references: {len(combined[gap]["evidence_ids"])}')
    print('Output:', a.output)
    print('LOCAL FIELD REVIEW COMPLETE; no external calls; prior output unchanged')


if __name__ == '__main__':
    main()
