"""Offline regression and schema checks against an explicitly selected preprocessor."""
import argparse
import importlib.util
import sys
import dataclasses
import json
import hashlib
import sqlite3
import time
import random
from collections import Counter
from pathlib import Path
from datetime import datetime, timedelta, timezone


def load(path, name):
    path = path.resolve(strict=True)
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


def check_groups(m, events, groups, audit=None):
    by_id = {e.event_id: e for e in events}
    def valid(e):
        try: return datetime.fromisoformat(e.ts).tzinfo is not None
        except (ValueError, TypeError): return False
    expected = {e.event_id for e in events if not e.is_noise and valid(e)}
    membership = [i for g in groups for i in g.event_ids]
    assert len(membership) == len(set(membership)) and set(membership) == expected
    assert len({g.group_id for g in groups}) == len(groups)
    for g in groups:
        evs = [by_id[i] for i in g.event_ids]
        ts = [datetime.fromisoformat(e.ts) for e in evs]
        assert ts == sorted(ts)
        assert g.group_id == hashlib.sha256(','.join(sorted(g.event_ids)).encode()).hexdigest()[:12]
        assert g.hosts == sorted({e.host for e in evs if e.host}) and len(g.hosts) <= 1
        assert datetime.fromisoformat(g.start_ts) == ts[0] and datetime.fromisoformat(g.end_ts) == ts[-1]
        assert g.counts['event_count'] == len(evs) <= m.GROUP_MAX_EVENTS
        assert (ts[-1]-ts[0]).total_seconds() <= m.GROUP_MAX_SPAN_SECONDS
        assert max(((b-a).total_seconds() for a,b in zip(ts,ts[1:])), default=0) <= m.GROUP_SPLIT_GAP_SECONDS
        assert g.shared_entities == {'users': sorted({e.user for e in evs if e.user}), 'ips':sorted({ip for e in evs for ip in (e.src_ip,e.dest_ip) if ip})}
        assert len(g.nearby_noise_event_ids) == len(set(g.nearby_noise_event_ids))
        for nid in g.nearby_noise_event_ids:
            n = by_id[nid]
            assert n.is_noise and n.host in g.hosts and ts[0] <= datetime.fromisoformat(n.ts) <= ts[-1]
    if audit:
        assert set(audit['ungrouped_invalid_timestamp_ids']) == {e.event_id for e in events if not e.is_noise and not valid(e)}
        assert audit['grouped_event_count'] + audit['noise_event_count'] + len(audit['ungrouped_invalid_timestamp_ids']) == len(events)
        assert audit['group_count'] == len(groups)
        segments = [s for c in audit['clusters'] for s in c['segments']]
        assert {s['group_id'] for s in segments} == {g.group_id for g in groups}
        gm = {eid:g.group_id for g in groups for eid in g.event_ids}
        for cluster in audit['clusters']:
            allowed = {s['group_id'] for s in cluster['segments']}
            for edge in cluster['relationship_edges']:
                assert gm[edge['source_event_id']] in allowed and gm[edge['target_event_id']] in allowed
            for edge in cluster['cut_edges']:
                assert gm[edge['source_event_id']] != gm[edge['target_event_id']]
            for s in cluster['segments']:
                assert set(s['related_group_ids']) <= allowed - {s['group_id']}


def synthetic(m):
    base = datetime(2026,12,5,13,tzinfo=timezone.utc)
    def e(id, t, pid=None, kind='process_create', host='ws-01', source='wazuh_sysmon', **kw):
        return m.NormalizedEvent(event_id=id, ts=(base+timedelta(seconds=t)).isoformat() if t is not None else None, host=host, source_type=source, event_kind=kind, process_id=pid, **kw)
    def parts(gs): return sorted(tuple(sorted(g.event_ids)) for g in gs)
    net = dict(src_ip='10.50.10.20',src_port=12345,dest_ip='10.50.10.21',dest_port=443,protocol='tcp')
    checks = []
    def test(label, events, expected=None, audit_check=None):
        try:
            groups,audit=m.group_events_with_audit(events)
            check_groups(m,events,groups,audit)
            if expected is not None: assert parts(groups)==sorted(tuple(sorted(x)) for x in expected),parts(groups)
            if audit_check: assert audit_check(audit)
            shuffled=events.copy(); random.Random(42).shuffle(shuffled)
            again,again_audit=m.group_events_with_audit(shuffled)
            assert parts(again)==parts(groups) and again_audit==audit
            assert parts(m.group_events(events,mode='entity'))==parts(groups)
            checks.append((label,True)); print('PASS:',label)
        except Exception as err:
            checks.append((label,False)); print('FAIL:',label,repr(err))
    test('parent-child', [e('p',0,1,process_name='a.exe'),e('c',1,2,parent_process_id=1,parent_process_name='a.exe')],[['p','c']])
    test('generic parent isolation',[e('p',0,1,process_name='explorer.exe'),e('c',1,2,parent_process_id=1,parent_process_name='explorer.exe')],[['p'],['c']])
    test('PID reuse and termination',[e('a',0,1),e('end',1,1,'process_terminate'),e('unknown',2,1,'network_connection'),e('b',3,1)],[['a','end'],['unknown'],['b']])
    test('same host, same PID but missing starts',[e('a',0,1,'network_connection'),e('b',1,1,'network_connection')],[['a'],['b']])
    test('same PID across hosts',[e('a',0,1),e('b',0,1,host='ws-02')],[['a'],['b']])
    test('unrelated orphan',[e('p',0,1),e('dns',1,kind='dns',source='suricata')],[['p'],['dns']])
    test('equal timestamp order',[e('a',0,1),e('b',0,2),e('o',1,kind='dns',source='suricata')],[['a'],['b'],['o']])
    test('corroborated flow',[e('p',0,1),e('n',1,1,'network_connection',**net),e('s',2,kind='flow',source='suricata',**net)],[['p','n','s']])
    test('ambiguous flow cannot bridge trees',[e('a',0,1),e('b',0,2),e('an',1,1,'network_connection',**net),e('bn',1,2,'network_connection',**net),e('s',2,kind='flow',source='suricata',**net)],[['a','an'],['b','bn'],['s']])
    test('same tuple network-only',[e('s1',1,kind='flow',source='suricata',**net),e('s2',2,kind='tls',source='suricata',**net)],[['s1','s2']])
    test('different flow ports',[e('s1',1,kind='flow',source='suricata',**net),e('s2',2,kind='flow',source='suricata',**dict(net,src_port=12346))],[['s1'],['s2']])
    test('same username and IP not sufficient',[e('a',0,1,user='alex',dest_ip='8.8.8.8'),e('b',1,2,user='alex',dest_ip='8.8.8.8')],[['a'],['b']])
    test('invalid time explicitly accounted',[e('a',0,1),e('invalid',None,1)],[['a']],lambda a:a['ungrouped_invalid_timestamp_ids']==['invalid'])
    test('noise context never membership',[e('a',0,1),e('b',1,1,'network_connection'),e('noise',.5,kind='stats',source='suricata',is_noise=True)],[['a','b']])
    for gap in (119,120,121):
        test(f'pause boundary {gap}s',[e('a',0,1),e('b',gap,1,'network_connection')],[['a','b']] if gap<=120 else [['a'],['b']],lambda a:True if gap<=120 else a['clusters'][0]['segments'][1]['split_reason']==['max_pause'] and len(a['clusters'][0]['cut_edges'])==1)
    for span in (599,600,601):
        evs=[e('a',0,1)]+[e(str(t),t,1,'network_connection') for t in range(100,span,100)]+[e('z',span,1,'network_connection')]
        test(f'span boundary {span}s',evs,audit_check=lambda a,span=span:a['group_count']==(1 if span<=600 else 2) and (span<=600 or 'max_span' in a['clusters'][0]['segments'][1]['split_reason']))
    for count in (499,500,501):
        evs=[e('a',0,1)]+[e(str(i),i/100,1,'network_connection') for i in range(1,count)]
        test(f'size boundary {count}',evs,audit_check=lambda a,count=count:a['group_count']==(1 if count<=500 else 2) and (count<=500 or 'max_event_count' in a['clusters'][0]['segments'][1]['split_reason']))
    print(f'SYNTHETIC: {sum(ok for _,ok in checks)}/{len(checks)} passed')
    return all(ok for _,ok in checks)


def read_events(db,m):
    fields={f.name for f in dataclasses.fields(m.NormalizedEvent)}
    with sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True) as c:
        c.row_factory=sqlite3.Row
        runs=[r[0] for r in c.execute('select distinct run from normalized_events')]
        if len(runs)!=1: raise ValueError('Expected exactly one stored run')
        events=[]
        for row in c.execute('select * from normalized_events order by ts,event_id'):
            values={k:row[k] for k in row.keys() if k in fields}
            values['mitre_ids']=json.loads(values['mitre_ids'] or '[]')
            values['is_noise']=bool(values['is_noise'])
            events.append(m.NormalizedEvent(**values))
        return events


def evaluate(m,db,baseline=None,out=None):
    events=read_events(db,m)
    t=time.perf_counter(); groups,audit=m.group_events_with_audit(events); duration=time.perf_counter()-t
    check_groups(m,events,groups,audit)
    shuffled=events.copy();random.Random(42).shuffle(shuffled)
    repeated,second=m.group_events_with_audit(shuffled)
    assert [g.to_dict() for g in groups]==[g.to_dict() for g in repeated] and audit==second
    def metrics(groups):
        sizes=[len(g.event_ids) for g in groups]
        return {'groups':len(groups),'singletons':sum(n==1 for n in sizes),'largest':max(sizes,default=0),'at_cap':sum(n==500 for n in sizes),'members':sum(sizes)}
    report={'new':metrics(groups),'seconds':round(duration,3),'original_clusters':audit['original_cluster_count'],'cut_relationships':sum(len(c['cut_edges']) for c in audit['clusters']),'relationship_counts':audit['relationship_counts'],'invalid_timestamp_count':len(audit['ungrouped_invalid_timestamp_ids']),'noise_count':audit['noise_event_count'],'schema_checks':'PASS','shuffled_input_reproducibility':'PASS'}
    if baseline:
        old_events=read_events(db,baseline)
        t=time.perf_counter(); old=baseline.group_events(old_events,[e for e in old_events if e.is_noise],mode='entity'); report['old']=metrics(old);report['old_seconds']=round(time.perf_counter()-t,3)
    print('REAL DATA (unlabelled, noise flags fixed):',json.dumps(report,indent=2))
    print('No ground-truth accuracy claim; group count and relationship checks are not precision/recall.')
    if out:
        out.write_text(json.dumps({'report':report,'audit':audit},indent=2),encoding='utf-8')
        print('Audit written:',out)


def main():
    p=argparse.ArgumentParser();p.add_argument('source',type=Path);p.add_argument('--db',type=Path);p.add_argument('--baseline-source',type=Path);p.add_argument('--out',type=Path);a=p.parse_args()
    m=load(a.source,'grouping_under_test');print('Source:',m.__file__)
    if not synthetic(m): raise SystemExit(1)
    if a.db: evaluate(m,a.db,load(a.baseline_source,'old_grouping') if a.baseline_source else None,a.out)
if __name__=='__main__':main()
