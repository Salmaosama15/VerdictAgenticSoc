"""Local, read-only field-availability review for the current Task #6 incident.
Diagnostic only: no external requests, no raw values printed, no gap closure.
"""
import argparse
import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def present(value):
    return isinstance(value, str) and value.strip().casefold() not in {'', '-', 'n/a', 'null', 'none'}


def payload_data(payload):
    raw = json.loads(payload)
    return raw.get('_source', raw).get('data', {})


def process_counts(rows):
    counts = Counter()
    for data in rows:
        win = data.get('win', {})
        system, ev = win.get('system', {}), win.get('eventdata', {})
        provider, code = system.get('providerName'), str(system.get('eventID'))
        if (provider, code) not in {('Microsoft-Windows-Sysmon', '1'), ('Microsoft-Windows-Security-Auditing', '4688')}:
            continue
        image = (ev.get('image') or ev.get('newProcessName') or '').replace('\\', '/').rsplit('/', 1)[-1].lower()
        if image in {'powershell.exe', 'cmd.exe', 'net.exe'}:
            counts[(image, 'records')] += 1
            counts[(image, 'with_command_line')] += int(present(ev.get('commandLine')))
    return {name: {'records': counts[(name, 'records')], 'with_command_line': counts[(name, 'with_command_line')]}
            for name in ('powershell.exe', 'cmd.exe', 'net.exe')}


def network_counts(rows):
    counts = Counter()
    for data in rows:
        port = str(data.get('dest_port'))
        if port not in {'53', '1900'}:
            continue
        counts[(port, 'records')] += 1
        counts[(port, 'with_destination')] += int(present(data.get('dest_ip')))
        dns = data.get('dns', {})
        questions = dns.get('queries', [])
        has_domain = present(dns.get('rrname')) or any(isinstance(q, dict) and present(q.get('rrname')) for q in questions)
        counts[(port, 'with_dns_name')] += int(has_domain)
    return {port: {key: counts[(port, key)] for key in ('records', 'with_destination', 'with_dns_name')}
            for port in ('53', '1900')}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('db', type=Path)
    p.add_argument('--group', type=Path, required=True)
    p.add_argument('--enriched', type=Path, required=True)
    p.add_argument('--perception', type=Path, required=True)
    a = p.parse_args()
    path = a.db.resolve(strict=True)
    group, envelope, output = map(load, (a.group, a.enriched, a.perception))
    enriched = envelope['enrichment']
    if path.name.casefold() == 'evaluation.db' or group['source'] != 'wazuh':
        p.error('Approved Wazuh store only')
    if not group['incident_id'] == envelope['incident_id'] == enriched['incident_id'] == output['incident_id']:
        p.error('Incident identity mismatch')
    seed_ids = set(group['event_ids'])
    mapping = enriched['canonical_evidence_map']
    if set(mapping.values()) != seed_ids or len(mapping) != len(seed_ids):
        p.error('Initial evidence mapping mismatch')
    audit = [entry for entry in output['audit_trail'] if entry['step'] == 'nona_collection_audit']
    if len(audit) != 1:
        p.error('Expected one collection audit')
    iterations = audit[0]['metadata']['iterations']
    new_ids = {eid for iteration in iterations for eid in iteration['new_event_ids']}
    all_ids = seed_ids | new_ids
    if len(all_ids) > 1200 or seed_ids & new_ids:
        p.error('Unexpected evidence count or overlap')
    timeline_ids = {eid for entry in output['timeline'] for eid in entry['event_ids']}
    if not timeline_ids <= all_ids:
        p.error('Timeline contains unknown IDs')
    by_id = {}
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as conn:
        conn.execute('PRAGMA query_only=ON')
        for eid in sorted(all_ids):
            row = conn.execute('SELECT host, source, payload FROM raw_events WHERE event_id=?', (eid,)).fetchone()
            if not row or row[1] != 'wazuh' or row[0] not in output['hosts']:
                p.error('Missing or out-of-scope evidence reference')
            by_id[eid] = (row[0], payload_data(row[2]))
    initial = [by_id[eid][1] for eid in seed_ids if by_id[eid][0] == group['host']]
    combined = [data for host, data in by_id.values() if host == group['host']]
    print('Initial/new unique IDs:', len(seed_ids), len(new_ids))
    print('Initial process field coverage:', process_counts(initial))
    print('Combined process field coverage:', process_counts(combined))
    print('Referenced PowerShell event types and content presence:')
    for label in ('E16', 'E17', 'E18', 'E19'):
        eid = mapping.get(label)
        if eid is None:
            print(label, 'not mapped')
            continue
        win = by_id[eid][1].get('win', {})
        system, ev = win.get('system', {}), win.get('eventdata', {})
        print(label, 'event ID:', system.get('eventID'), 'script text present:', present(ev.get('scriptBlockText')),
              'fragment:', ev.get('messageNumber'), '/', ev.get('messageTotal'))
    print('Initial network field coverage:', network_counts(initial))
    print('Combined network field coverage:', network_counts(combined))
    for iteration in iterations:
        counts = Counter((x.get('method'), x.get('status')) for x in iteration['query_audit'])
        print('Iteration:', iteration['iteration'], 'audit counts:', dict(counts))
        print('Remaining budgets:', iteration['budgets'])
        print('Uncovered window reasons:', [w.get('reason') for report in iteration['refinement_reports']
                                             for w in report.get('uncovered_windows', [])])
    print('LOCAL FIELD COVERAGE REVIEW COMPLETE; no gap automatically closed')


if __name__ == '__main__':
    main()
