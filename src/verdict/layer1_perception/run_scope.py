"""Construct a bounded investigation from trusted, run-specific Perception inputs.

Offline snapshots only: a local operator approves the manifest and database hashes.
Never derive remote identities from observed agent addresses or model output.
"""

import hashlib
import json
import re
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from verdict.layer1_perception.cross_host import (
    HostInventory,
    normalize_alias,
    normalize_ip,
)
from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
from verdict.layer1_perception.strict_query_guard import (
    MAX_WINDOW_SECONDS,
    normalize_time,
)

_MANIFEST_FIELDS = {
    'run_id', 'origin', 'source', 'endpoints', 'time_window_utc',
    'counts', 'sha256', 'sanitization',
}
_POLICY_FIELDS = {'run_id', 'manifest_sha256', 'database_sha256', 'non_unique_addresses', 'hosts'}


def file_sha256(path):
    """Hash the exact bytes of a local snapshot, not a logical table projection."""
    with Path(path).open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def _read_object(path):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError('Duplicate JSON key')
            out[key] = value
        return out

    data = json.loads(Path(path).read_text(encoding='utf-8-sig'), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError('Expected JSON object')  # noqa: TRY004
    return data


def _labels(values):
    if not isinstance(values, (list, tuple, set, frozenset)):
        raise ValueError('Expected a collection of host labels')  # noqa: TRY004
    labels = [normalize_alias(value) for value in values]
    if any(value is None for value in labels) or len(labels) != len(set(labels)):
        raise ValueError('Invalid or duplicate host labels')
    return set(labels)


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-fA-F]{64}', value) is not None


@dataclass(frozen=True)
class RunScope:
    run_id: str
    hosts: frozenset
    start: str
    end: str
    inventory: HostInventory
    store: TargetedEvidenceStore


def open_run_scope(db, manifest_path, policy_path, *, authorized_hosts, start, end):
    """Use an operator-approved subset and window, never trust a manifest as authorization.

    policy_path is a local, independently approved sidecar for this exact run and
    immutable DB snapshot. Hashes bind versions but do not prove provenance.
    Any ambiguous identity is excluded even if one owner is outside the scope.
    """
    manifest = _read_object(manifest_path)
    policy = _read_object(policy_path)
    if set(manifest) != _MANIFEST_FIELDS:
        raise ValueError('Expected only the minimal Perception manifest fields')
    if manifest['origin'] != 'real_lab' or manifest['source'] != 'wazuh_archives+alerts':
        raise ValueError('Unexpected manifest origin or source')
    if (not isinstance(manifest['counts'], dict)
            or set(manifest['counts']) != {'events', 'alerts'}
            or any(type(n) is not int or n < 0 for n in manifest['counts'].values())):
        raise ValueError('Invalid manifest counts')
    if (not isinstance(manifest['sha256'], dict)
            or set(manifest['sha256']) != {'sanitized_events'}
            or not _digest(manifest['sha256']['sanitized_events'])):
        raise ValueError('Invalid manifest sanitized-events hash')
    if (not isinstance(manifest['sanitization'], list)
            or any(not isinstance(x, str) for x in manifest['sanitization'])):
        raise ValueError('Invalid sanitization metadata')
    if (set(policy) != _POLICY_FIELDS or not isinstance(manifest['run_id'], str)
            or not manifest['run_id'].strip() or policy['run_id'] != manifest['run_id']):
        raise ValueError('Run policy does not match manifest')
    if (not _digest(policy['manifest_sha256'])
            or file_sha256(manifest_path) != policy['manifest_sha256'].lower()):
        raise ValueError('Manifest hash mismatch')
    db = Path(db).resolve(strict=True)
    if db.name.casefold() == 'evaluation.db' or not db.is_file():
        raise ValueError('Expected a Perception evidence database')
    if any(Path(str(db) + suffix).exists() for suffix in ('-wal', '-journal', '-shm')):
        raise ValueError('Use a closed offline SQLite snapshot, not a live database')
    if (not _digest(policy['database_sha256'])
            or file_sha256(db) != policy['database_sha256'].lower()):
        raise ValueError('Database hash mismatch')
    endpoints = _labels(manifest['endpoints'])
    hosts = _labels(authorized_hosts)
    if not hosts or not hosts <= endpoints:
        raise ValueError('Host scope exceeds approved run endpoints')
    window = manifest['time_window_utc']
    if not isinstance(window, list) or len(window) != 2:
        raise ValueError('Invalid manifest window')
    lower, upper = (normalize_time(t) for t in window)
    start, end = normalize_time(start), normalize_time(end)
    if not lower <= start < end <= upper:
        raise ValueError('Investigation exceeds manifest window')
    if datetime.fromisoformat(end) - datetime.fromisoformat(start) > timedelta(seconds=MAX_WINDOW_SECONDS):
        raise ValueError('Investigation window exceeds collector limit')
    if not isinstance(policy['non_unique_addresses'], list):
        raise ValueError('Explicit shared-address policy required')  # noqa: TRY004
    if not isinstance(policy['hosts'], dict) or set(policy['hosts']) != endpoints:
        raise ValueError('Policy must cover every manifest endpoint; empty mappings are permitted')
    # Examine all endpoints before narrowing authorization, so a shared address
    # cannot become unique merely because one owner is outside the incident scope.
    address_owners = defaultdict(set)
    alias_owners = defaultdict(set)
    for host, mapping in policy['hosts'].items():
        if (not isinstance(mapping, dict) or set(mapping) != {'addresses', 'aliases'}
                or not isinstance(mapping['addresses'], list)):
            raise ValueError('Invalid host mapping')
        for address in mapping['addresses']:
            if not isinstance(address, str) or normalize_ip(address) is None:
                raise ValueError('Invalid inventory address')
            address_owners[normalize_ip(address)].add(host)
        for alias in _labels(mapping['aliases']) | {host}:
            alias_owners[alias].add(host)
    excluded = set(policy['non_unique_addresses']) | {
        addr for addr, owners in address_owners.items() if len(owners) > 1
    }
    inventory = HostInventory(hosts, non_unique_addresses=excluded)
    for address, owners in address_owners.items():
        if len(owners) == 1 and owners <= hosts:
            inventory.register(next(iter(owners)), address)
    for alias, owners in alias_owners.items():
        if len(owners) == 1 and owners <= hosts:
            inventory.register_alias(next(iter(owners)), alias)
    store = TargetedEvidenceStore(db, hosts, start, end)
    with closing(store._connect()) as conn:
        columns = {row['name'] for row in conn.execute('PRAGMA table_info(raw_events)')}
        if not {'event_id', 'source', 'host', 'timestamp', 'payload'} <= columns:
            raise ValueError('Incompatible evidence schema')
        sources = {row[0] for row in conn.execute('SELECT DISTINCT source FROM raw_events')}
        if sources - {'wazuh', 'wazuh_alert'}:
            raise ValueError('Non-Perception source present in database')
        db_hosts = {normalize_alias(row[0]) for row in conn.execute(
            'SELECT DISTINCT host FROM raw_events'
        ) if normalize_alias(row[0]) is not None}
        if not db_hosts <= endpoints:
            raise ValueError('Database host outside manifest endpoints')
    return RunScope(manifest['run_id'], frozenset(hosts), start, end, inventory, store)

