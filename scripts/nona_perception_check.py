"""Local selected-seed integration diagnostic, using real recorded telemetry.

No API calls or ground truth. Manual test gap, not an enriched incident.
The team snapshot is mounted as import paths, never copied over teammate code.
"""

import argparse
import json
import sqlite3
import sys
from collections import defaultdict
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path


def iso_datetime(value):
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Unsupported JSON type: {type(value).__name__}")


def configure_paths(team):
    """Resolve the current split package layout for this diagnostic only."""
    own = Path(__file__).resolve().parents[1] / 'src' / 'verdict'
    shared = team.resolve() / 'src' / 'verdict'
    legacy = team.resolve() / 'verdict'
    if not (shared / 'perception' / 'pipeline.py').is_file():
        raise FileNotFoundError('Team pipeline missing')
    if not (legacy / 'layer1_perception' / 'preprocessor.py').is_file():
        raise FileNotFoundError('Team preprocessor missing')
    sys.path.insert(0, str(shared.parent))
    import verdict
    verdict.__path__ = [str(own), str(shared), str(legacy)]
    import verdict.layer1_perception
    verdict.layer1_perception.__path__ = [str(own / 'layer1_perception'),
                                          str(legacy / 'layer1_perception')]


def selected_seed(db):
    """Same retrospective diagnostic as the already verified pivot test."""
    from verdict.layer1_perception.cross_host import (
        HostInventory,
        discover_candidates,
        normalize_ip,
    )
    from verdict.layer1_perception.query_tools import extract_field, unpack_payload

    hosts = {'dc-01', 'ws-01', 'ws-02'}
    inventory = HostInventory(hosts)
    ips = defaultdict(set)
    with sqlite3.connect(db.as_uri() + '?mode=ro', uri=True) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.row_factory = sqlite3.Row
        for row in conn.execute("SELECT host,payload FROM raw_events WHERE source='wazuh'"):
            if row['host'] not in hosts:
                continue
            agent = unpack_payload(row['payload']).get('agent', {})
            addr = normalize_ip(agent.get('ip'))
            if addr:
                ips[row['host']].add(addr)
            name = agent.get('name')
            if isinstance(name, str) and name.casefold() == row['host'].casefold():
                inventory.register_alias(row['host'], name)
        for host, addresses in ips.items():
            if len(addresses) == 1:
                inventory.register(host, next(iter(addresses)))
        for row in conn.execute("SELECT event_id,source,host,timestamp,payload FROM raw_events "
                                "WHERE source='wazuh' AND host='dc-01' ORDER BY timestamp,event_id"):
            ev = dict(row)
            if extract_field(ev['payload'], 'windows_event_id') != ['4624']:
                continue
            candidates = discover_candidates([ev], inventory)
            if any(c['candidate_host'] == 'ws-02' and any(
                o['field'] == 'auth_workstation' and o['evidence_kind'] == 'remote_logon'
                for o in c['observations']) for c in candidates):
                return ev, inventory
    raise ValueError('No matching authentication seed; no successful pivot claimed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('db', type=Path)
    parser.add_argument('--team-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    path = args.db.resolve(strict=True)
    if path.name.casefold() == 'evaluation.db':
        parser.error('Ground truth is not permitted')
    if args.output.resolve() == path or args.output.suffix.lower() != '.json':
        parser.error('Output must be a separate JSON file')
    configure_paths(args.team_root)
    from verdict.layer1_perception.evidence_collector import EvidenceCollector
    from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
    from verdict.layer1_perception.perception_adapter import (
        PerceptionFetcher,
        run_perception,
    )

    seed, inventory = selected_seed(path)
    center = datetime.fromisoformat(seed['timestamp'])
    start = (center - timedelta(seconds=120)).isoformat()
    end = (center + timedelta(seconds=120)).isoformat()
    store = TargetedEvidenceStore(path, inventory.authorized_hosts, start, end)
    collector = EvidenceCollector(store, 'real-auth-integration-check', ['dc-01'], start, end,
                                  initial_events=[seed], inventory=inventory, planner_budget=0)
    fetcher = PerceptionFetcher(collector)
    output = run_perception(fetcher, summary='Selected real authentication seed; relationship only',
                            missing_evidence=['Need corroborating remote authentication evidence'])
    data = asdict(output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=iso_datetime), encoding='utf-8')
    print('Diagnostic: real telemetry, manual gap, deterministic fallback, provisional inventory')
    print('Hosts:', output.hosts)
    print('Unique canonical events:', len(fetcher.events))
    print('Timeline entries:', len(output.timeline))
    print('Iterations:', output.iterations_used)
    print('Evidence sufficient:', output.evidence_sufficient)
    print('Route:', output.route_to)
    print('Output:', args.output)
    assert 'ws-02' in output.hosts
    assert not output.evidence_sufficient
    assert output.route_to == 'layer_2'
    assert len(fetcher.events) == len(set(fetcher.events))
    print('REAL TELEMETRY PERCEPTION ADAPTER CHECK PASSED')


if __name__ == '__main__':
    main()
