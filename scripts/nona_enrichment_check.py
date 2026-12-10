"""Local RAG preflight; optional approved external enrichment, no auto gap closure."""
import argparse
import importlib
import importlib.util
import json
import os
import sys
from pathlib import Path

from nona_perception_check import configure_paths


def configure_salma(salma):
    root = salma.resolve() / 'src' / 'verdict'
    for part in ('common', 'knowledge'):
        package = importlib.import_module(f'verdict.{part}')
        package.__path__ = [str(root / part)]
    # Keep Carol's actual pipeline, but use Salma's newer enrichment module.
    importlib.import_module('verdict.perception')
    name = 'verdict.perception.enrichment'
    spec = importlib.util.spec_from_file_location(name, root / 'perception' / 'enrichment.py')
    if spec is None or spec.loader is None:
        raise ImportError('Salma enrichment source missing')
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_group(db, group):
    from verdict.layer1_perception.evidence_store import TargetedEvidenceStore
    from verdict.layer1_perception.perception_adapter import normalize_rows

    path = db.resolve(strict=True)
    if path.name.casefold() == 'evaluation.db' or group['source'] != 'wazuh':
        raise ValueError('Only the approved Wazuh evidence store is allowed')
    ids = group['event_ids']
    if not ids or len(ids) != len(set(ids)) or len(ids) > 200:
        raise ValueError('Invalid group evidence IDs')
    host, start, end = group['host'], group['window_start'], group['window_end']
    store = TargetedEvidenceStore(path, {host}, start, end)
    result = store.retrieve({'tool': 'get_events', 'host': host, 'start': start,
                             'end': end, 'source': 'wazuh', 'limit': 200})
    if result['status'] != 'success' or result['matched_count'] != result['returned_count']:
        raise ValueError('Incomplete initial window')
    rows = {r['event_id']: r for r in result['events']}
    if not set(ids) <= rows.keys():
        raise ValueError('Grouped evidence not found in database')
    # Normalize the original window, retaining context for noise rules.
    normalized = {ev.event_id: ev for ev in normalize_rows(rows.values())}
    return [normalized[eid] for eid in ids]


def to_incident(group, normalized, stable_id):
    from verdict.common.schemas import Event, Incident

    events, canonical = [], {}
    for ev in normalized:
        source = {'wazuh_sysmon': 'sysmon', 'suricata': 'suricata'}.get(ev.source_type, 'wazuh')
        # Restricted projection: no original raw payload, command line, IP or user.
        # Rule descriptions and process basenames remain untrusted and may be sensitive.
        raw = {'canonical_event_id': ev.event_id, 'event_kind': ev.event_kind,
               'description': ev.rule_description or ev.event_kind}
        for attr, key in [('process_name', 'image'), ('parent_process_name', 'parentImage')]:
            value = getattr(ev, attr, None)
            if isinstance(value, str) and value:
                raw[key] = value.replace('\\', '/').rsplit('/', 1)[-1][:200]
        if ev.dest_port is not None:
            raw['dest_port'] = ev.dest_port
        event = Event(ts=ev.ts, host=ev.host, source=source,
                      rule_id=str(ev.rule_id) if ev.rule_id is not None else None,
                      mitre_technique=next(iter(ev.mitre_ids or []), None), raw=raw)
        sid = stable_id(event)
        if sid in canonical:
            raise ValueError('Enrichment ID collision')
        canonical[sid] = ev.event_id
        events.append(event)
    return Incident(incident_id=group['incident_id'], events=events), canonical


def translate(explained, canonical):
    labels = {label: canonical[sid] for label, sid in explained.evidence_map.items()}
    hints = []
    for hint in explained.ttp_hints:
        refs = [labels[label] for label in hint.evidence_event_ids if label in labels]
        if refs:
            hints.append({'technique_id': hint.technique_id,
                          'justification': hint.justification,
                          'supporting_event_ids': list(dict.fromkeys(refs))})
    result = explained.model_dump(mode='json')
    result['canonical_evidence_map'] = labels
    result['pipeline_ttp_hints'] = hints
    result['gap_review_required'] = True
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('db', type=Path)
    p.add_argument('--group', required=True, type=Path)
    p.add_argument('--team-root', required=True, type=Path)
    p.add_argument('--salma-root', required=True, type=Path)
    p.add_argument('--chroma', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--allow-external-approved', action='store_true',
                   help='Only after team approval of external processing of telemetry projection and RAG context')
    a = p.parse_args()
    if a.output.suffix.lower() != '.json' or a.output.resolve() in (a.db.resolve(), a.group.resolve()):
        p.error('Use separate JSON output')
    os.environ['ANONYMIZED_TELEMETRY'] = 'False'
    configure_paths(a.team_root)
    enrichment = configure_salma(a.salma_root)
    from verdict.knowledge.vector_store import VectorStore

    group = json.loads(a.group.read_text(encoding='utf-8-sig'))
    normalized = load_group(a.db, group)
    incident, canonical = to_incident(group, normalized, enrichment.stable_event_id)
    store = VectorStore(path=str(a.chroma.resolve(strict=True)))
    counts = {'MITRE': store.mitre.count(), 'Lab': store.lab.count(), 'Shared': store.shared.count()}
    if not counts['MITRE'] or not counts['Lab']:
        raise ValueError('Knowledge base is empty')
    enricher = enrichment.Enricher(store=store)
    ctx = enricher.retrieve(incident)
    if not ctx or not any(k.startswith('MITRE:') for k in ctx):
        raise ValueError('MITRE retrieval returned no references')
    result = {'mode': 'local_rag_preview', 'incident_id': incident.incident_id,
              'canonical_event_count': len(canonical), 'collection_counts': counts,
              'context_refs': list(ctx), 'external_api_called': False}
    print('Canonical incident events:', len(canonical))
    print('Collection counts:', counts)
    print('RAG context references:', len(ctx))
    if a.allow_external_approved:
        from verdict.common.llm_client import LLMClient

        llm = LLMClient(layer='L1')
        if llm.provider != 'deepseek' or str(llm.client.base_url).rstrip('/') != 'https://api.deepseek.com':
            raise ValueError('Unexpected provider or endpoint; external call blocked')
        enricher.llm = llm
        explained = enricher.enrich(incident)
        result.update(mode='approved_external_enrichment', external_api_called=True,
                      enrichment=translate(explained, canonical), provider_usage=llm.usage)
        print('Enrichment status:', explained.status)
        print('Missing evidence count:', len(explained.missing_evidence))
        print('Mapped evidence references:', len(result['enrichment']['canonical_evidence_map']))
        print('Provider usage:', llm.usage)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print('Output:', a.output)
    if a.allow_external_approved:
        if explained.status != 'ok' or not llm.usage['calls']:
            raise SystemExit('ENRICHMENT NOT VERIFIED')
        print('ACTUAL ENRICHMENT RESPONSE RECEIVED; gap quality still requires review')
    else:
        print('LOCAL RAG PREFLIGHT PASSED; no DeepSeek call')


if __name__ == '__main__':
    main()
