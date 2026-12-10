"""Retrospective Task #6 cross-host validation using authorized sanitized telemetry.
Run with PYTHONPATH pointing to the Batch B src directory. No external API calls.
This diagnostic does not establish malicious lateral movement or blind detection.
"""
import argparse
import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from verdict.layer1_perception.cross_host import (
    HostInventory,
    discover_candidates,
    normalize_ip,
)
from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.query_tools import extract_field, unpack_payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('db', type=Path, help='Authorized sanitized APT29 SQLite database')
    parser.add_argument("--non-unique-address", action="append", required=True,
                        help="Trusted shared address for this recording; repeat as needed")
    args = parser.parse_args()
    path = args.db.resolve(strict=True)
    if path.name.casefold() == 'evaluation.db':
        parser.error('Ground-truth databases are not permitted')
    hosts = {'dc-01', 'ws-01', 'ws-02'}
    ips, aliases = defaultdict(set), defaultdict(set)
    with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.row_factory = sqlite3.Row
        for row in conn.execute("SELECT host,payload FROM raw_events WHERE source='wazuh'"):
            host = row['host']
            if host not in hosts:
                continue
            agent = unpack_payload(row['payload']).get('agent', {})
            address = normalize_ip(agent.get('ip'))
            name = agent.get('name')
            if address:
                ips[host].add(address)
            if isinstance(name, str) and name.casefold() == host.casefold():
                aliases[host].add(name)
        inventory = HostInventory(hosts, non_unique_addresses=args.non_unique_address)
        for host in sorted(hosts):
            if len(ips[host]) == 1:
                inventory.register(host, next(iter(ips[host])))
            for alias in sorted(aliases[host]):
                inventory.register_alias(host, alias)
        print('Metadata-derived address counts:', {h: len(ips[h]) for h in sorted(hosts)})
        print('Inventory is provisional; independent historical verification is still required.')
        print('Excluded shared addresses:', sorted(inventory.non_unique_addresses))
        seed = None
        for row in conn.execute("SELECT event_id,source,host,timestamp,payload FROM raw_events WHERE source='wazuh' AND host='dc-01' ORDER BY timestamp,event_id"):
            event = dict(row)
            candidates = discover_candidates([event], inventory)
            if (extract_field(event['payload'], 'windows_event_id') == ['4624']
                and any(c['candidate_host'] == 'ws-02' and any(o['field'] == 'auth_workstation' and o['evidence_kind'] == 'remote_logon' for o in c['observations']) for c in candidates)):
                seed = event
                break
    if seed is None:
        print('No matching real authentication seed. No positive result claimed.')
        return 2
    center = datetime.fromisoformat(seed['timestamp'])
    start = (center - timedelta(seconds=120)).isoformat()
    end = (center + timedelta(seconds=120)).isoformat()
    store = TargetedEvidenceStore(path, hosts, start, end)
    collector = EvidenceCollector(store, 'real-auth-check', ['dc-01'], start, end,
                                  initial_events=[seed], inventory=inventory, planner_budget=0)
    result = collector.collect_raw('real-auth-check', ['dc-01'], ['Need corroborating remote authentication evidence'], 1)
    print('Test mode: selected real seed; deterministic fallback; no external API')
    print('pivoted_hosts:', result['pivoted_hosts'])
    print('new_records:', len(result['raw_events']))
    print('new_records_by_host:', {h: sum(e['host'] == h for e in result['raw_events']) for h in result['active_hosts']})
    print('active_hosts:', result['active_hosts'])
    print('remaining_gaps:', result['remaining_missing_evidence'])
    print('resolved_gaps:', result['resolved_gaps'])
    for candidate in result['pivot_candidates']:
        print('candidate:', candidate['observed_on'], candidate['candidate_host'], candidate['pivot_status'])
    print('No malicious lateral movement conclusion is asserted.')
    print('Positive relationship verified:' , 'ws-02' in result['pivoted_hosts'])
    return 0 if 'ws-02' in result['pivoted_hosts'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
