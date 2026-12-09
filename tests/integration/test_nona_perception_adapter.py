"""Run separately against the pinned team snapshot (VERDICT_TEAM_ROOT)."""

import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

TEAM = os.environ.get('VERDICT_TEAM_ROOT')
if not TEAM:
    pytest.skip('Set VERDICT_TEAM_ROOT for team integration tests', allow_module_level=True)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
from nona_perception_check import configure_paths

configure_paths(Path(TEAM))

from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.perception_adapter import (
    PerceptionFetcher,
    normalize_rows,
    run_perception,
)
from verdict.layer1_perception.query_guard import QueryGuardError

START = '2026-01-01T10:00:00.000000Z'
END = '2026-01-01T10:05:00.000000Z'
TS = '2026-01-01T10:02:00.000000Z'
GAP = 'Need high severity security evidence'


def row(eid, source='wazuh'):
    return {'event_id': eid, 'source': source, 'host': 'host-a', 'timestamp': TS,
            'payload': json.dumps({'id': 'same-original-id', 'agent': {'name': 'host-a'},
                                   'timestamp': TS, 'rule': {'level': 12, 'description': 'Test alert'},
                                   'data': {}})}


def make_fetcher(tmp_path, assessor=None):
    records = [row('canonical-1'), row('canonical-2'), row('truth', 'caldera')]
    path = tmp_path / 'telemetry.db'
    with sqlite3.connect(path) as conn:
        conn.execute('CREATE TABLE raw_events (event_id TEXT PRIMARY KEY, source TEXT, '
                     'host TEXT, timestamp TEXT, payload TEXT)')
        conn.executemany('INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)',
                         [tuple(record.values()) for record in records])
    store = TargetedEvidenceStore(path, {'host-a'}, START, END)
    collector = EvidenceCollector(store, 'incident-1', ['host-a'], START, END,
                                  initial_events=records[:1], planner_budget=0)
    return PerceptionFetcher(collector, assessor=assessor)


def test_canonical_ids_preserved():
    events = normalize_rows([row('canonical-1'), row('canonical-2')])
    assert [e.event_id for e in events] == ['canonical-1', 'canonical-2']
    assert [e.raw_ref for e in events] == ['canonical-1', 'canonical-2']
    assert all(e.host == 'host-a' and e.ts == TS for e in events)


def test_ground_truth_rejected():
    with pytest.raises(QueryGuardError):
        normalize_rows([row('truth', 'caldera')])


def test_actual_pipeline_no_implicit_resolution(tmp_path):
    fetcher = make_fetcher(tmp_path)
    result = run_perception(fetcher, summary='Integration test', missing_evidence=[GAP])
    assert set(fetcher.events) == {'canonical-1', 'canonical-2'}
    assert len(result.timeline) == 2
    assert not result.evidence_sufficient
    assert result.route_to == 'layer_2'
    assert result.audit_trail[-1]['step'] == 'nona_collection_audit'


@pytest.mark.parametrize('refs', [['unknown'], ['canonical-1'], []])
def test_unsupported_resolution_retains_gap(tmp_path, refs):
    fetcher = make_fetcher(tmp_path, lambda *_: {GAP: refs})
    result = run_perception(fetcher, summary='Test', missing_evidence=[GAP])
    assert not result.evidence_sufficient


def test_trusted_assessor_with_new_reference(tmp_path):
    fetcher = make_fetcher(tmp_path, lambda *_: {GAP: ['canonical-2']})
    result = run_perception(fetcher, summary='Test', missing_evidence=[GAP])
    assert result.evidence_sufficient
    assert result.route_to == 'layer_2'  # No validated control candidates.
    assert fetcher.history[0]['resolved_gap_evidence'] == {GAP: ['canonical-2']}


def test_assessor_error_fail_closed(tmp_path):
    def failing(*_):
        raise RuntimeError('review unavailable')
    fetcher = make_fetcher(tmp_path, failing)
    result = run_perception(fetcher, summary='Test', missing_evidence=[GAP])
    assert not result.evidence_sufficient
    assert fetcher.history[0]['assessor_error'] == 'RuntimeError'


def test_preflight_can_satisfy_field_request_without_queries(tmp_path):
    from verdict.layer1_perception.local_gap_review import LocalFieldReviewer

    fetcher = make_fetcher(tmp_path)
    raw = fetcher.collector.initial_evidence['canonical-1']
    payload = json.loads(raw['payload'])
    payload['data'] = {'win': {'system': {'providerName': 'Microsoft-Windows-Sysmon', 'eventID': '1'},
                               'eventdata': {'image': 'cmd.exe', 'commandLine': 'present'}}}
    raw['payload'] = json.dumps(payload)
    fetcher = PerceptionFetcher(fetcher.collector, local_reviewer=LocalFieldReviewer('host-a', {}))
    gap = 'Command-line arguments of cmd.exe on host-a'
    result = run_perception(fetcher, summary='Test', missing_evidence=[gap])
    assert result.evidence_sufficient and result.iterations_used == 0
    assert not fetcher.collector.audit
    assert result.audit_trail[-1]['metadata']['initial_resolved_gap_evidence'] == {gap: ['canonical-1']}


def test_preflight_leaves_authorization_unknown(tmp_path):
    from verdict.layer1_perception.local_gap_review import LocalFieldReviewer

    fetcher = make_fetcher(tmp_path)
    fetcher.local_reviewer = LocalFieldReviewer('host-a', {})
    gap = 'Whether the observed executable is authorized'
    result = run_perception(fetcher, summary='Test', missing_evidence=[gap])
    assert not result.evidence_sufficient
    assert result.audit_trail[-1]['metadata']['initial_field_review'][gap]['status'] == 'unreviewed'
