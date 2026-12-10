"""Use a previously generated enrichment with the real bounded Perception loop.

The input is local and untrusted. Only explicit local field requests can close. The
operator controls hosts/time; the optional external planner sends summaries.
"""
import argparse
import json
import sqlite3
from collections import defaultdict
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path

from nona_enrichment_check import configure_salma
from nona_perception_check import configure_paths, iso_datetime


def validate_enrichment(group, envelope):
    if (envelope.get('mode') != 'approved_external_enrichment'
            or envelope.get('external_api_called') is not True):
        raise ValueError('Expected completed actual enrichment output')
    e = envelope['enrichment']
    if (e.get('status') != 'ok' or envelope.get('incident_id') != group['incident_id']
            or e.get('incident_id') != group['incident_id']):
        raise ValueError('Enrichment status or incident identity mismatch')
    ids = group['event_ids']
    if not ids or len(ids) != len(set(ids)) or len(ids) > 200:
        raise ValueError('Invalid group evidence IDs')
    known = set(ids)
    mapping = e['canonical_evidence_map']
    if (not isinstance(mapping, dict) or set(mapping.values()) != known
            or len(mapping) != len(known)):
        raise ValueError('Enrichment references do not match the complete initial group')
    gaps = e['missing_evidence']
    if (not isinstance(gaps, list) or not gaps or len(gaps) > 20
            or any(not isinstance(g, str) or not g.strip() or len(g) > 1024 for g in gaps)):
        raise ValueError('Invalid or empty evidence-gap list: analyst review needed')
    if any('degraded mode' in g.casefold() for g in gaps):
        raise ValueError('Degraded enrichment requires analyst review')
    hints = e.get('pipeline_ttp_hints', [])
    for hint in hints:
        refs = hint['supporting_event_ids']
        if not refs or not set(refs) <= known:
            raise ValueError('Ungrounded technique hint')
    if not isinstance(e['summary'], str) or not e['summary'].strip():
        raise ValueError('Missing enrichment summary')
    return e


def provisional_inventory(path, hosts, start, end):
    from verdict.layer1_perception.cross_host import HostInventory, normalize_ip
    from verdict.layer1_perception.query_tools import unpack_payload

    inventory = HostInventory(hosts)
    ips = defaultdict(set)
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.row_factory = sqlite3.Row
        for host in sorted(hosts):
            rows = conn.execute(
                "SELECT host,payload FROM raw_events WHERE source='wazuh' "
                'AND host=? AND timestamp>=? AND timestamp<=?', (host, start, end)
            )
            for row in rows:
                agent = unpack_payload(row['payload']).get('agent', {})
                addr = normalize_ip(agent.get('ip'))
                if addr:
                    ips[row['host']].add(addr)
                name = agent.get('name')
                if isinstance(name, str) and name.casefold() == row['host'].casefold():
                    inventory.register_alias(row['host'], name)
    # Do not map a host with changing/multiple addresses; do not pick among collisions.
    owners = defaultdict(set)
    for host, addresses in ips.items():
        for address in addresses:
            owners[address].add(host)
    for host, addresses in ips.items():
        if len(addresses) == 1:
            address = next(iter(addresses))
            if owners[address] == {host}:
                inventory.register(host, address)
    return inventory


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('db', type=Path)
    p.add_argument('--group', required=True, type=Path)
    p.add_argument('--enriched', required=True, type=Path)
    p.add_argument('--team-root', required=True, type=Path)
    p.add_argument('--salma-root', required=True, type=Path)
    p.add_argument('--hosts', required=True, nargs='+')
    p.add_argument('--start', required=True)
    p.add_argument('--end', required=True)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--allow-external-approved', action='store_true')
    a = p.parse_args()
    path = a.db.resolve(strict=True)
    if path.name.casefold() == 'evaluation.db':
        p.error('Ground truth is prohibited')
    if a.output.suffix.lower() != '.json' or a.output.resolve() in {
        path, a.group.resolve(), a.enriched.resolve()
    }:
        p.error('Output must be a separate JSON file')
    group = json.loads(a.group.read_text(encoding='utf-8-sig'))
    envelope = json.loads(a.enriched.read_text(encoding='utf-8-sig'))
    enriched = validate_enrichment(group, envelope)
    configure_paths(a.team_root)
    from verdict.layer1_perception.evidence_collector import EvidenceCollector
    from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
    from verdict.layer1_perception.local_gap_review import LocalFieldReviewer
    from verdict.layer1_perception.perception_adapter import (
        PerceptionFetcher,
        run_perception,
    )
    from verdict.layer1_perception.strict_query_guard import normalize_time

    start, end = normalize_time(a.start), normalize_time(a.end)
    if not timedelta(0) < datetime.fromisoformat(end) - datetime.fromisoformat(start) <= timedelta(hours=2):
        p.error('Scope must be positive and at most two hours')
    hosts = {h.strip().lower() for h in a.hosts}
    initial_host = group['host']
    if (group['source'] != 'wazuh' or initial_host not in hosts
            or not start <= normalize_time(group['window_start']) < normalize_time(group['window_end']) <= end):
        p.error('Initial group is outside approved scope')
    store = TargetedEvidenceStore(path, hosts, start, end)
    seed = store.retrieve({'tool': 'get_events', 'host': initial_host,
                           'start': group['window_start'], 'end': group['window_end'],
                           'source': 'wazuh', 'limit': 200})
    if seed['status'] != 'success' or seed['matched_count'] != seed['returned_count']:
        raise ValueError('Initial group window incomplete')
    by_id = {row['event_id']: row for row in seed['events']}
    initial = [by_id[eid] for eid in group['event_ids']]
    inventory = provisional_inventory(path, hosts, start, end)
    client = None
    if a.allow_external_approved:
        configure_salma(a.salma_root)
        from verdict.layer1_perception.shared_planner_client import build_shared_client

        client = build_shared_client()
        if (client.client.provider != 'deepseek'
                or str(client.client.client.base_url).rstrip('/') != 'https://api.deepseek.com'):
            raise ValueError('Unexpected provider or endpoint: request blocked')
    collector = EvidenceCollector(store, group['incident_id'], [initial_host], start, end,
                                  initial_events=initial, inventory=inventory, client=client,
                                  allow_external_planner=a.allow_external_approved,
                                  planner_budget=5 if client else 0)
    fetcher = PerceptionFetcher(collector, local_reviewer=LocalFieldReviewer(
        initial_host, enriched['canonical_evidence_map']))
    output = run_perception(fetcher, summary=enriched['summary'],
                            missing_evidence=enriched['missing_evidence'],
                            ttp_hints=enriched.get('pipeline_ttp_hints', []),
                            context_refs=enriched.get('context_refs', []))
    data = asdict(output)
    data['audit_trail'].append({'step': 'enriched_diagnostic',
                               'detail': 'Initial enrichment; limited local field review, not general semantic closure',
                               'metadata': {'inventory': 'provisional scoped agent metadata',
                                            'external_planner_enabled': a.allow_external_approved,
                                            'initial_event_ids': group['event_ids'],
                                            'initial_gaps': enriched['missing_evidence']}})
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=iso_datetime), encoding='utf-8')
    llm_successes = sum(x.get('method') == 'llm' and x.get('returned_count', 0) > 0
                        for x in collector.audit)
    print('LLM queries returning evidence:', llm_successes)
    print('Input gaps:', len(enriched['missing_evidence']))
    print('Initial field requests satisfied:', len(fetcher.local_resolutions(fetcher.initial_review)))
    print('Initial events:', len(initial))
    print('New unique events:', len(fetcher.events) - len(initial))
    print('Hosts:', output.hosts)
    print('Iterations:', output.iterations_used)
    print('Provider usage:', collector.planner_usage)
    print('Audit:', [(x.get('method'), x.get('status')) for x in collector.audit])
    print('Evidence sufficient:', output.evidence_sufficient)
    print('Uncertainties:', len(output.declared_uncertainties))
    print('Route:', output.route_to)
    print('Output:', a.output)
    print('ENRICHED COLLECTION DIAGNOSTIC COMPLETE; general semantic reassessment still pending')


if __name__ == '__main__':
    main()
