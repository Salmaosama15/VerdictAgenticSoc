"""Run-specific scope is narrower than trusted capture metadata, never wider."""

import json
import sqlite3

import pytest
from test_collector_pivots import END, HOSTS, START, A, B, C, anchor, collect, related

from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.run_scope import file_sha256, open_run_scope


@pytest.fixture
def run_files(tmp_path):
    db = tmp_path / 'evidence.db'
    with sqlite3.connect(db) as conn:
        conn.execute('CREATE TABLE raw_events (event_id TEXT PRIMARY KEY, source TEXT, '
                     'host TEXT, timestamp TEXT, payload TEXT)')
        conn.executemany('INSERT INTO raw_events VALUES (?,?,?,?,?)', [anchor(), related()])
    manifest = tmp_path / 'manifest.perception.json'
    policy = tmp_path / 'policy.json'
    manifest.write_text(json.dumps({
        'run_id': 'test-run', 'origin': 'real_lab', 'source': 'wazuh_archives+alerts',
        'endpoints': sorted(HOSTS), 'time_window_utc': [START, END],
        'counts': {'events': 2, 'alerts': 0},
        'sha256': {'sanitized_events': '0' * 64}, 'sanitization': [],
    }))
    policy.write_text(json.dumps({
        'run_id': 'test-run', 'manifest_sha256': file_sha256(manifest),
        'database_sha256': file_sha256(db), 'non_unique_addresses': ['10.0.0.99'],
        'hosts': {h: {'addresses': [ip], 'aliases': []}
                  for h, ip in [('host-a', A), ('host-b', B), ('host-c', C)]},
    }))
    return db, manifest, policy


def load(files, **kwargs):
    return open_run_scope(*files, **{'authorized_hosts': HOSTS, 'start': START,
                                     'end': END, **kwargs})


def update_policy(files, change):
    path = files[2]
    value = json.loads(path.read_text())
    change(value)
    path.write_text(json.dumps(value))


def test_policy_scope_supports_real_collector_contract(run_files):
    scope = load(run_files)
    collector = EvidenceCollector(scope.store, 'inc-1', ['host-a'], scope.start,
                                  scope.end, inventory=scope.inventory, planner_budget=0)
    result = collect(collector)
    assert result['pivoted_hosts'] == ['host-b']
    assert scope.inventory.resolve('10.0.0.99') is None
    assert result['resolved_gaps'] == []


def test_accepts_wazuh_alert_rows_but_retrieves_only_raw_wazuh(run_files):
    with sqlite3.connect(run_files[0]) as conn:
        conn.execute(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
            ('alert-row', 'wazuh_alert', 'host-a', START, '{}'),
        )
    update_policy(run_files, lambda policy: policy.update(
        database_sha256=file_sha256(run_files[0])
    ))

    scope = load(run_files)
    collector = EvidenceCollector(scope.store, 'inc-1', ['host-a'], scope.start,
                                  scope.end, inventory=scope.inventory, planner_budget=0)
    result = collect(collector)

    assert {row['source'] for row in result['raw_events']} == {'wazuh'}
    assert 'alert-row' not in {row['event_id'] for row in result['raw_events']}


def test_reject_wrong_run(run_files):
    update_policy(run_files, lambda value: value.update(run_id='other-run'))
    with pytest.raises(ValueError, match='Run policy'):
        load(run_files)


def test_reject_mismatched_manifest_hash(run_files):
    run_files[1].write_text(run_files[1].read_text() + '\n')
    with pytest.raises(ValueError, match='Manifest hash'):
        load(run_files)


def test_reject_mismatched_database_hash(run_files):
    update_policy(run_files, lambda value: value.update(database_sha256='0' * 64))
    with pytest.raises(ValueError, match='Database hash'):
        load(run_files)


def test_reject_unknown_host(run_files):
    with pytest.raises(ValueError, match='Host scope'):
        load(run_files, authorized_hosts={'host-d'})


def test_reject_outside_capture_window(run_files):
    with pytest.raises(ValueError, match='manifest window'):
        load(run_files, start='2026-01-01T09:59:00Z')


def test_reject_ground_truth_manifest_fields(run_files):
    path = run_files[1]
    value = json.loads(path.read_text())
    value['control_state'] = 'test'
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError, match='minimal Perception'):
        load(run_files)


def test_collision_with_non_authorized_host_stays_excluded(run_files):
    def change(policy):
        policy['hosts']['host-c']['addresses'] = [B]
        policy['hosts']['host-c']['aliases'] = ['host-b']
    update_policy(run_files, change)
    scope = load(run_files, authorized_hosts={'host-a', 'host-b'})
    assert scope.inventory.resolve(B) is None
    assert scope.inventory.resolve_alias('host-b') is None
    assert 'host-c' not in scope.inventory.authorized_hosts


def test_missing_inventory_host_rejected(run_files):
    update_policy(run_files, lambda policy: policy['hosts'].pop('host-c'))
    with pytest.raises(ValueError, match='cover every'):
        load(run_files)


def test_alias_only_allowed_without_guessing_ip(run_files):
    update_policy(run_files, lambda policy: policy['hosts']['host-b'].update(addresses=[]))
    scope = load(run_files)
    assert scope.inventory.resolve(B) is None
    assert scope.inventory.resolve_alias('host-b') == 'host-b'


def test_reject_database_with_evaluation_rows(run_files):
    db = run_files[0]
    with sqlite3.connect(db) as conn:
        conn.execute("INSERT INTO raw_events VALUES ('truth','caldera','host-a',?, '{}')", (START,))
    update_policy(run_files, lambda policy: policy.update(database_sha256=file_sha256(db)))
    with pytest.raises(ValueError, match='Non-Perception source'):
        load(run_files)
