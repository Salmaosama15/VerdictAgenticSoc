"""VERDICT V3 enriched evaluation dashboard. Place in <repository>/dashboard/app_v3_enriched.py."""
from __future__ import annotations

import dataclasses
import json
import os
import re
import subprocess
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = Path(os.environ.get('VERDICT_DEMO_DIR', str(ROOT.parent / 'demo')))
HOSTS = ('dc-01', 'ws-01', 'ws-02')
EVALUATION = DEMO / 'grouping-evaluation'
CORRELATION_FIELDS = {'Process GUID':'process_guid', 'Parent process GUID':'parent_process_guid', 'Process':'process_name', 'PID':'process_id', 'Source IP':'src_ip', 'Source port':'src_port', 'Destination IP':'dest_ip', 'Destination port':'dest_port', 'Protocol':'protocol', 'Flow ID':'flow_id', 'Sensor interface':'flow_interface', 'Subject domain':'user_domain', 'Subject logon ID':'logon_id', 'Target account':'target_user_name', 'Target domain':'target_user_domain', 'Target logon ID':'target_logon_id', 'File path':'target_file_path'}

def read_grouping_evaluation(raw_rows):
    # Read-only evaluation, never supplied to the Stage A/B investigation.
    report = json.loads((EVALUATION/'comparison.json').read_text(encoding='utf-8-sig'))
    ids = {r.get('event_id') for r in raw_rows}
    if not ids or None in ids or '' in ids:
        raise ValueError('Scoped canonical evidence IDs are unavailable.')
    db = EVALUATION/'layer1_enriched_evaluation.db'
    if not db.is_file():
        raise FileNotFoundError(str(db))
    rows = []
    with sqlite3.connect(db.resolve().as_uri()+'?mode=ro', uri=True) as conn:
        conn.execute('PRAGMA query_only=ON')
        for eid, host, ts, kind, noise, old, new in conn.execute(
            'SELECT n.canonical_event_id,n.host,n.ts,n.event_kind,n.is_noise,n.group_id,v.group_id '
            'FROM normalized_events n LEFT JOIN experimental_v2_membership v ON n.event_id=v.event_id'):
            if eid in ids:
                rows.append({'Event ID':eid,'Machine':host,'Timestamp (UTC)':ts,'What Happened':kind,'Frozen noise':bool(noise),'Legacy group':old,'V2 group':new})
    if len(rows) != len(ids) or {r['Event ID'] for r in rows} != ids:
        raise ValueError('Evaluation snapshot does not exactly match the scoped canonical event IDs.')
    return report, sorted(rows, key=lambda r:(r['Timestamp (UTC)'] or '',r['Event ID']))



def audit_meta(result, step):
    return [x['metadata'] for x in result.get('audit_trail', []) if x.get('step') == step]


def evidence_metrics(result):
    """Distinguish initial events from additions using actual canonical IDs."""
    nona = result['nona_collection']
    records = nona['retrieved_evidence']
    ids = {e['event_id'] for e in records}
    audit = audit_meta(result, 'nona_collection_audit')
    start = audit_meta(result, 'perception_start')
    if not audit or not start:
        raise ValueError('Missing collection or initial-evidence audit')
    new = {eid for a in audit for it in a['iterations'] for eid in it['new_event_ids']}
    initial = start[0]['initial_event_count']
    if not new <= ids or len(ids) - len(new) != initial or len(ids) != len(records):
        raise ValueError('Evidence counts disagree with canonical ID audit')
    return initial, len(new), len(ids), new


def run_pipeline(hosts, start, end, group, gaps, max_iters, grouping_mode):
    for stamp in (start, end):
        if not stamp.endswith('Z'):
            raise ValueError('Use UTC timestamps ending in Z.')
    a, b = [datetime.fromisoformat(s.replace('Z', '+00:00')) for s in (start, end)]
    if not timedelta(0) < b-a <= timedelta(hours=2):
        raise ValueError('Choose a positive time window of at most two hours.')
    if not hosts or not set(hosts) <= set(HOSTS):
        raise ValueError('Choose authorized lab hosts.')
    cli = ROOT / 'scripts' / 'run_layer1_pipeline.py'
    db, manifest, policy, chroma = (DEMO / 'apt29-events-only.db', DEMO / 'manifest.perception.json', DEMO / 'inventory-policy.json', ROOT / 'data' / 'chroma')
    for p in (cli, db, manifest, policy, chroma):
        if not p.exists():
            raise FileNotFoundError(str(p))
    env = os.environ.copy()
    env['PYTHONPATH'] = os.pathsep.join((str(ROOT / 'src'), str(ROOT)))
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    env['ANONYMIZED_TELEMETRY'] = 'False'
    env['VERDICT_GROUPING_MODE'] = grouping_mode
    with tempfile.TemporaryDirectory(prefix='verdict-offline-') as tmp:
        out = Path(tmp) / 'result.json'
        cmd = [sys.executable, '-B', str(cli), str(db), '--manifest', str(manifest), '--inventory-policy', str(policy), '--hosts', *hosts, '--start', start, '--end', end, '--chroma', str(chroma), '--max-iterations', str(max_iters), '--output', str(out)]
        if group.strip():
            cmd += ['--group-id', group.strip()]
        for gap in gaps:
            cmd += ['--missing-evidence', gap]
        # No shell, no external LLM flag, no raw payload flag, no evaluation DB.
        process = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=180)
        if process.returncode != 0 or not out.is_file():
            raise RuntimeError(f'Backend exit code {process.returncode}; output present: {out.is_file()}\n{process.stderr[-4000:]}')
        result = json.loads(out.read_text(encoding='utf-8-sig'))
    if result.get('raw_payload_included') is not False:
        raise ValueError('Backend output is not the expected minimized result')
    evidence_metrics(result)
    return result


def _local_module(module, root):
    if not Path(module.__file__).resolve().is_relative_to(root.resolve()):
        raise RuntimeError(f'Wrong repository module: {module.__file__}')
    return module


def preview_worker(mode, hosts, start, end):
    """Run the same Stage A loader and Farah pipeline in an isolated process."""
    import importlib
    sys.path[:0] = [str(ROOT / 'src'), str(ROOT)]
    verdict = importlib.import_module('verdict')
    _local_module(verdict, ROOT)
    # This repo currently contains both src/verdict and verdict/.
    paths = [str(p) for p in (ROOT/'src'/'verdict', ROOT/'verdict') if p.is_dir()]
    verdict.__path__ = paths
    l1 = importlib.import_module('verdict.layer1_perception')
    l1.__path__ = [str(Path(p)/'layer1_perception') for p in paths if (Path(p)/'layer1_perception').is_dir()]
    scope_mod = _local_module(importlib.import_module('verdict.layer1_perception.run_scope'), ROOT)
    orch = _local_module(importlib.import_module('verdict.perception.orchestrator'), ROOT)
    db = DEMO / 'apt29-events-only.db'
    scope = scope_mod.open_run_scope(db, DEMO/'manifest.perception.json', DEMO/'inventory-policy.json', authorized_hosts=set(hosts), start=start, end=end)
    raw, stats = orch._load_raw_events(db, scope.hosts, scope.start, scope.end)
    result = {'run_id': scope.run_id, 'raw_load_stats': stats,
              'raw': [{k:e.get(k) for k in ('timestamp','host','source','event_id')} for e in raw]}
    if mode == 'raw':
        return result
    prep = _local_module(importlib.import_module('verdict.layer1_perception.preprocessor'), ROOT)
    import inspect
    if 'include_stats' not in inspect.signature(prep.run_pipeline).parameters:
        raise RuntimeError(f'Unexpected preprocessor version: {prep.__file__}')
    requested = os.environ.get('VERDICT_GROUPING_MODE', 'legacy')
    if not hasattr(prep, 'verdict_grouping_mode') or prep.verdict_grouping_mode() != requested:
        raise RuntimeError('Install the live grouping selector in the actual preprocessor first.')
    normalized, groups, ingest = prep.run_pipeline(raw, include_stats=True)
    if groups and any(g.group_reason.startswith('evidence_relationships') != (requested == 'v2') for g in groups):
        raise RuntimeError('Actual grouping reasons disagree with selected mode.')
    result['grouping_mode'] = requested
    membership = {eid:g.group_id for g in groups for eid in g.event_ids}
    result.update(normalized=[{'Timestamp (UTC)':e.ts,'Cluster ID':membership.get(e.event_id,'—'),
        'Machine':e.host,'Log Source':e.source_type,'What Happened':e.event_kind,
        'Noise':e.is_noise,'Event ID':e.event_id,
        **{label:getattr(e,field,None) for label,field in CORRELATION_FIELDS.items()}} for e in normalized],
        groups=[{'Cluster ID':g.group_id,'Machines':', '.join(g.hosts),'Events':len(g.event_ids),
                 'First Seen':g.start_ts,'Last Seen':g.end_ts,'Reason':g.group_reason} for g in groups],
        ingest_stats=ingest,
        correlation_fields_available=all(k in getattr(prep.NormalizedEvent,'__dataclass_fields__',{}) for k in ('process_guid','flow_id','logon_id')))
    return result


def preview(mode, hosts, start, end, grouping_mode):
    if not hosts:
        raise ValueError('Select at least one authorized host.')
    env = os.environ.copy()
    env.update(PYTHONPATH=os.pathsep.join((str(ROOT/'src'),str(ROOT))),
               PYTHONDONTWRITEBYTECODE='1', ANONYMIZED_TELEMETRY='False', VERDICT_GROUPING_MODE=grouping_mode)
    with tempfile.TemporaryDirectory(prefix='verdict-preview-') as tmp:
        out = Path(tmp)/'preview.json'
        cmd = [sys.executable,'-B',str(Path(__file__).resolve()),'--preview-stage-a',mode,str(out),start,end,*hosts]
        proc = subprocess.run(cmd,cwd=ROOT,env=env,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=180)
        if proc.returncode or not out.is_file():
            raise RuntimeError(f'Stage A exit code {proc.returncode}\n{proc.stderr[-3000:]}')
        return json.loads(out.read_text(encoding='utf-8'))


# Presets are analyst-supplied requests for a controlled offline demonstration.
# None is an attack label, ground-truth input or a forced routing decision.
SCENARIOS = {
    'Assess probable intent (offline)': ('Need process creation and command line evidence',),
    'Baseline investigation': (),
    'Resolve a specific evidence gap': ('command-line arguments of cmd.exe on ws-02',),
    'Investigate process and network activity': ('Need process creation and command line evidence', 'Need network communication evidence'),
    'Custom investigation': (),
}


def assess_intent(result):
    """Offline advisory hypothesis from observed, non-noise process records.

    This deliberately narrow rule does not infer maliciousness, attack outcome,
    group attribution or a relationship to an initial cluster from co-occurrence.
    """
    evidence = result['nona_collection']['retrieved_evidence']
    hits = []
    for e in evidence:
        if e.get('is_noise') is not False or e.get('is_benign_noise') is True:
            continue
        if e.get('event_kind') != 'process_create':
            continue
        if e.get('source_type') not in ('wazuh_sysmon', 'wazuh_security'):
            continue
        if not isinstance(e.get('event_id'), str) or not e['event_id']:
            continue
        exe = str(e.get('process_name') or '').replace(chr(92), '/').rsplit('/',1)[-1].casefold()
        if exe not in ('net.exe','net1.exe'):
            continue
        command = e.get('command_line')
        if not isinstance(command, str):
            continue
        # Require a complete read-only group query. Reject changes, extra commands,
        # additional arguments, and ambiguous/malformed tokenization.
        m = re.fullmatch(r'\s*(?:"([^"]+)"|([^\s"]+))\s+group(?:\s+(?:"([^"]+)"|([^\s"/]+)))?\s+/domain\s*', command, re.I)
        if not m:
            continue
        invoked = (m.group(1) or m.group(2)).replace(chr(92), '/').rsplit('/',1)[-1].casefold()
        if invoked not in (exe,exe.removesuffix('.exe')):
            continue
        target = (m.group(3) or m.group(4) or '').strip()
        # Never treat a switch or a command separator as a group name.
        if target and (target.startswith(('/', '-')) or not re.fullmatch(r'[\w .-]{1,120}',target)):
            continue
        hits.append({'event_id':e['event_id'],'host':e.get('host'), 'timestamp':e.get('timestamp'), 'process':exe, 'group_queried':target or '(all domain groups)'})
    hits = sorted(hits,key=lambda e:(str(e.get('timestamp') or ''),e['event_id']))
    if not hits:
        return {'status':'insufficient_evidence','method':'offline narrow process-command rules v1',
                'probable_objective':'Undetermined — insufficient evidence for a supported objective under the current rules.',
                'possible_broader_objective':None,'supporting_events':[],
                'alternative_explanation':'Routine administrative or background activity remains possible.',
                'limitations':'This rule set does not cover all objectives. Collect relevant process, identity and network evidence, then request semantic review. No malicious intent established.'}
    targets = sorted({e['group_queried'] for e in hits},key=str.casefold)
    domain_controllers = all(t.casefold() == 'domain controllers' for t in targets)
    return {'status':'supported_behavioral_hypothesis','method':'offline narrow process-command rules v1',
            'probable_objective': ('Active Directory reconnaissance: identifying domain controllers.' if domain_controllers else 'Active Directory reconnaissance: enumerating domain groups.'),
            'possible_broader_objective':'Infrastructure or identity discovery, potentially preceding lateral movement; this is a hypothesis, not an observed subsequent action.',
            'supporting_events':hits,
            'alternative_explanation':'Legitimate domain administration or inventory activity.',
            'limitations':'Process records show an attempted read-only query, not its success, malicious intent or an ultimate attacker goal. Retrieved evidence may be contextual rather than causally linked to the initial group. Analyst review required.'}


def main():
    import streamlit as st
    st.set_page_config(page_title='VERDICT | Investigation workspace', layout='wide', initial_sidebar_state='collapsed')
    st.markdown('''<style>
    .stApp {background:#070d16;color:#e2eaf4;font-family:"Segoe UI",system-ui,sans-serif;}
    [data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"], [data-testid="collapsedControl"] {display:none!important;}
    [data-testid="stHeader"] {background:#070d16;}
    .block-container {max-width:1120px;padding:2.4rem 2.2rem 3rem;}
    h1,h2,h3 {color:#edf5ff!important;letter-spacing:-.025em;}
    .vd-brand {color:#54ead0;font:700 12px Consolas,monospace;letter-spacing:3px;margin-bottom:9px;}
    .vd-hero {border:1px solid #243c50;background:linear-gradient(115deg,#101e2d,#0d1521);border-radius:16px;padding:22px 26px;margin:14px 0 18px;}
    .vd-hero h2 {margin:4px 0 7px;padding:0;font-size:25px;}
    .vd-kicker {color:#63dcca;font-size:11px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase;}
    .vd-desc {color:#a7bbd0;font-size:14px;line-height:1.6;}
    .vd-step {display:flex;align-items:center;gap:14px;margin:25px 0 8px;padding:17px 19px;background:#101b29;border:1px solid #263a50;border-radius:12px;}
    .vd-num {flex:none;color:#68ecd5;background:#123537;border:1px solid #24545a;border-radius:9px;padding:10px 12px;font:bold 15px Consolas,monospace;}
    .vd-step-title {font-weight:700;color:#eaf3fc;font-size:17px;}
    .vd-state {margin-left:auto;color:#92b7c8;font-size:11px;letter-spacing:.6px;text-transform:uppercase;}
    .vd-route {border:1px solid #326c70;background:#102528;border-radius:13px;padding:20px 23px;margin:19px 0 10px;}
    .vd-route strong {display:block;font-size:20px;color:#a2f0e0;margin:6px 0;}
    [data-testid="stMetric"] {border:1px solid #23364a;border-radius:10px;padding:12px 15px;background:#101a27;}
    [data-testid="stMetricValue"] {color:#f1f7ff;}
    [data-testid="stExpander"] {border-color:#26374b!important;background:#0c1521;border-radius:9px;}
    .stButton button {border-radius:9px;min-height:42px;font-weight:600;}
    .stButton button[kind="primary"] {background:#56dfc4;color:#06251e;border-color:#56dfc4;}
    </style>''', unsafe_allow_html=True)
    st.markdown('<div class="vd-brand">VERDICT &nbsp; / &nbsp; SECURITY OPERATIONS</div>', unsafe_allow_html=True)
    st.title('Investigation workspace')
    st.caption('Layer 1 · Evidence-driven perception · Authorized lab replay · Normalization evaluation')
    st.markdown('''<div class="vd-hero"><div class="vd-kicker">Active case / lab scenario</div>
    <h2>APT29-inspired multi-host exercise</h2><div class="vd-desc">Investigate recorded endpoint and network telemetry, identify related activity, collect missing evidence when necessary, and determine the next defensive step. The exercise label is context for the operator, not a detection result or a backend input.</div></div>''', unsafe_allow_html=True)
    scenario = st.selectbox('Investigation scenario', list(SCENARIOS), help='Offline presets provide analyst requests, not autonomous LLM-generated gaps.')
    grouping_mode = st.selectbox('Live grouping algorithm', ['legacy','v2'], format_func=lambda x: {'legacy':'Legacy (working baseline)','v2':'V2 (experimental live investigation)'}[x])
    st.caption('Both Normalize and Go into Perception use the selected algorithm. V2 remains experimental.')
    gaps = SCENARIOS[scenario]
    if scenario == 'Custom investigation':
        gap_text = st.text_area('Evidence requests (one per line)', help='Optional analyst-supplied evidence gaps.')
        gaps = tuple(s.strip() for s in gap_text.splitlines() if s.strip())
    elif gaps:
        st.caption('Evidence to investigate: ' + ' · '.join(gaps))
    else:
        st.caption('No analyst-supplied gaps. The backend may skip adaptive collection.')
    with st.expander('Investigation scope & settings', expanded=False):
        hosts = st.multiselect('Authorized lab hosts', HOSTS, default=list(HOSTS))
        a,b = st.columns(2)
        start = a.text_input('Window start (UTC)', '2026-12-05T13:00:00Z')
        end = b.text_input('Window end (UTC)', '2026-12-05T13:01:00Z')
        a,b = st.columns(2)
        row_limit = a.slider('Table preview rows (display only)', 50, 2000, 400, 50)
        max_iters = b.slider('Maximum collection iterations', 0, 10, 3)
        st.caption('Authorized events-only snapshot. Evaluation databases excluded from investigation. External LLM processing disabled.')
    a,b,c = st.columns(3)
    a.metric('Authorized machines',len(hosts))
    b.metric('Investigation mode','Offline')
    c.metric('Response mode','Review only')
    st.caption('Scope: ' + (', '.join(h.upper() for h in hosts) or 'No hosts selected') + '  •  ' + start + ' → ' + end)

    def section(num,title,status):
        st.markdown(f'<div class="vd-step"><div class="vd-num">{num}</div><div class="vd-step-title">{title}</div><div class="vd-state">{status}</div></div>',unsafe_allow_html=True)
    def table(rows,height=260):
        if rows:
            st.dataframe(rows,use_container_width=True,hide_index=True,height=height)
        else:
            st.caption('No records to display.')
    def fail(exc):
        st.error('Operation failed. No simulated results were generated.')
        with st.expander('Technical error', expanded=True):
            st.code(str(exc))
    def stamp(p):
        try:
            s=p.stat();return (s.st_mtime_ns,s.st_size)
        except OSError:
            return None
    scope_key=(grouping_mode,tuple(hosts),start,end,tuple(stamp(DEMO/p) for p in ('apt29-events-only.db','manifest.perception.json','inventory-policy.json')))
    if st.session_state.get('scope_key') != scope_key:
        for k in ('raw_view','norm_view','verdict_result','incident_choice','raw_attempted','grouping_eval'):
            st.session_state.pop(k,None)
        st.session_state['scope_key']=scope_key

    section('01','Raw alerts & telemetry','Evidence intake')
    st.caption('Read-only telemetry from the validated run. Alert-specific export is not included in this snapshot.')
    refresh=st.button('Refresh telemetry')
    if refresh or not st.session_state.get('raw_attempted'):
        st.session_state['raw_attempted']=True
        for k in ('raw_view','norm_view','verdict_result','incident_choice','grouping_eval'):
            st.session_state.pop(k,None)
        try:
            with st.spinner('Validating scope and loading telemetry…'):
                st.session_state['raw_view']=preview('raw',hosts,start,end,grouping_mode)
        except Exception as exc:
            fail(exc)
    raw=st.session_state.get('raw_view')
    if raw:
        rows=raw['raw']
        a,b,c=st.columns(3)
        a.metric('Scoped events',len(rows));b.metric('Reporting hosts',len({e['host'] for e in rows}));c.metric('Scope','Validated')
        with st.expander(f'View raw alerts & telemetry · {len(rows):,} records'):
            table(rows[:row_limit],300)
            st.caption(f'Showing up to {row_limit:,} rows. The full scoped evidence is used by the backend.')
            with st.expander('Ingestion diagnostics'):
                st.json(raw['raw_load_stats'])

    section('02','Normalize & group incidents','Evidence preparation')
    st.caption('Standardize event fields, flag background noise and identify related activity using the actual preprocessor.')
    if st.button('Normalize', type='primary',disabled=not raw or not raw['raw']):
        for k in ('norm_view','verdict_result','incident_choice','grouping_eval'):
            st.session_state.pop(k,None)
        try:
            with st.spinner('Normalizing and grouping telemetry…'):
                st.session_state['norm_view']=preview('normalize',hosts,start,end,grouping_mode)
        except Exception as exc:
            fail(exc)
    norm=st.session_state.get('norm_view')
    group=''
    if norm:
        a,b,c=st.columns(3)
        a.metric('Normalized events',len(norm['normalized']));b.metric('Incident clusters',len(norm['groups']));c.metric('Routine noise flagged',norm['ingest_stats']['noise_event_count'])
        ordered=sorted(norm['groups'],key=lambda g:(-g['Events'],g['Cluster ID']))
        by_id={g['Cluster ID']:g for g in ordered}
        if ordered:
            group=st.selectbox('Incident to investigate',list(by_id),format_func=lambda x:f"{by_id[x]['Machines'].upper()}  •  {by_id[x]['Events']} events  •  {x}",key='incident_choice')
            chosen=by_id[group]
            st.caption(f"Selected incident: {chosen['Machines'].upper()} · {chosen['First Seen']} → {chosen['Last Seen']}")
        with st.expander(f"View grouped incidents · {len(ordered)} clusters"):
            table(ordered,300)
        if norm.get('correlation_fields_available'):
            st.caption('Enriched normalization is active. Live grouping: '+norm['grouping_mode'].upper())
        else:
            st.warning('Enriched normalization fields are not present in the imported preprocessor. Apply the normalization patch first.')
        with st.expander('Correlation fields · observed in the current window'):
            coverage=[{'Field':label,'Populated':sum(e.get(label) is not None and e.get(label)!='' for e in norm['normalized'])} for label in CORRELATION_FIELDS]
            table(coverage,300)
            net=[e for e in norm['normalized'] if e['Log Source']=='wazuh_sysmon' and e['What Happened']=='network_connection']
            complete=sum(all(e.get(k) is not None and e.get(k)!='' for k in ('Source IP','Source port','Destination IP','Destination port','Protocol')) for e in net)
            st.caption(f'Sysmon connection tuples complete: {complete}/{len(net)} in this window. Zero observed connections is not a failure.')
            if net:
                table(net[:row_limit],260)
        with st.expander('View standardized activity log'):
            table(norm['normalized'][:row_limit],300)
            st.caption('Display limit only. The backend processes all scoped records.')
            with st.expander('Normalization diagnostics'):
                st.json(norm['ingest_stats'])

    if raw and norm:
        with st.expander('Experimental grouping comparison · read-only'):
            st.caption('Offline full-run evaluation with frozen noise flags. These stored groups are not the live investigation input. The scoped membership view filters stored full-run groups; it does not re-cluster the current window.')
            if st.button('Load legacy vs V2 evaluation'):
                st.session_state.pop('grouping_eval',None)
                try:
                    st.session_state['grouping_eval']=read_grouping_evaluation(raw['raw'])
                except Exception as exc:
                    fail(exc)
            comparison=st.session_state.get('grouping_eval')
            if comparison:
                report, scoped=comparison
                old=report['results']['legacy-current']; new=report['results']['v2-current']
                a,b,c=st.columns(3)
                a.metric('Full-run legacy groups',f"{old['groups']:,}")
                b.metric('Full-run V2 groups',f"{new['groups']:,}")
                c.metric('Scoped evidence IDs matched',len(scoped))
                table([{'Algorithm':label,'Groups':r['groups'],'Singletons':r['singletons'],'Largest group':r['largest'],'Process identity F1':round(r['identity_proxy']['process']['f1'],4),'Flow identity F1':round(r['identity_proxy']['flow']['f1'],4)} for label,r in [('Legacy',old),('Experimental V2',new)]],180)
                st.caption('Identity-reference sample scores, not independently labelled attack accuracy.')
                a,b=st.columns(2)
                a.metric('Stored legacy groups intersecting scope',len({r['Legacy group'] for r in scoped if r['Legacy group']}))
                b.metric('Stored V2 groups intersecting scope',len({r['V2 group'] for r in scoped if r['V2 group']}))
                table(scoped[:row_limit],300)
                st.caption('These group IDs are evaluation-only and may differ from live window-specific group IDs. No evaluation rows enter Perception.')

    section('03','Go into Perception','Investigate & assess')
    st.caption('Assess evidence, retrieve missing records when needed, evaluate techniques and determine response readiness.')
    key=(scope_key,group,gaps,max_iters)
    if st.button('Go into Perception',type='primary',disabled=not bool(group)):
        st.session_state.pop('verdict_result',None)
        progress=st.progress(0,text='Starting validated offline investigation…')
        try:
            progress.progress(10,text='Running Perception backend · deterministic assessment, adaptive collection and routing if required…')
            r=run_pipeline(hosts,start,end,group,gaps,max_iters,grouping_mode)
            a=r['stage_a']
            if (a['selected_group_id']!=group or a['normalized_event_count']!=len(norm['normalized']) or a['group_count']!=len(norm['groups'])):
                raise ValueError('Stage A preview and backend disagree. Reload and normalize again.')
            r['requested_grouping_mode']=grouping_mode
            r['advisory_intent_assessment']=assess_intent(r)
            st.session_state['verdict_result']=(key,r)
            progress.progress(100,text='Investigation completed · verified backend output received')
        except Exception as exc:
            progress.empty();fail(exc)
    saved=st.session_state.get('verdict_result')
    if not saved or saved[0]!=key:
        st.caption('Choose an incident and start the investigation to see its results.')
        return
    r=saved[1];n=r['nona_collection']
    initial,added,total,new_ids=evidence_metrics(r)
    st.success('Investigation completed · result available for review')
    st.caption('Requested grouping mode: '+r['requested_grouping_mode'].upper()+' · Stage A group ID and counts matched.')
    a,b,c,d=st.columns(4)
    a.metric('Initial evidence',initial);b.metric('New evidence',added);c.metric('Total evidence',total);d.metric('Collection rounds',r['iterations_used'])
    with st.expander('View investigation stages & collection details'):
        st.write('1. Evidence assessment — offline deterministic mode; no DeepSeek call.')
        st.write(f"2. Additional evidence — {added} new records in {r['iterations_used']} collection round(s)." if r['iterations_used'] else '2. Additional evidence — collection not requested by backend.')
        st.write(f"3. Cross-host correlation — {len(n['pivot_candidates'])} candidate(s), {len(n['accepted_host_expansions'])} accepted host expansion(s).")
        st.write('4. Behavioral profiling and routing — backend completed; separate offline objective assessment available below.')
        tabs=st.tabs(['Queries','New evidence','Cross-host relationships','Gap review'])
        with tabs[0]: table(n['query_audit'])
        with tabs[1]: table([e for e in n['retrieved_evidence'] if e['event_id'] in new_ids])
        with tabs[2]:
            st.write('Accepted expansions:',n['accepted_host_expansions']);st.json(n['pivot_candidates'])
            st.caption('Candidates do not establish malicious lateral movement.')
        with tabs[3]:
            st.write('Remaining gaps:',n['remaining_gaps']);st.json(audit_meta(r,'nona_collection_audit'))
    left,right=st.columns([1.15,1])
    with left:
        st.subheader('Matched TTPs')
        table([{'Technique':t['technique_id'],'Name':t.get('technique_name'),'Tactic':t.get('tactic'),'Supporting events':len(t.get('supporting_event_ids',[]))} for t in r['ttp_matches']],260)
        st.caption('Technique matches are evidence-based indicators, not confirmed malicious intent.')
    with right:
        st.subheader('Behavior profile')
        st.write(r['summary'])
        st.markdown('**Observed machines**')
        st.write(', '.join(r['hosts']) or 'None identified')
        st.markdown('**Attacker intent**')
        intent=r['advisory_intent_assessment']
        st.write(intent['probable_objective'])
        if intent['possible_broader_objective']:
            st.caption('Possible broader objective: '+intent['possible_broader_objective'])
        st.caption('Alternative: '+intent['alternative_explanation'])
        st.caption('Offline advisory assessment · not an LLM inference or a confirmed attacker goal.')
        with st.expander('Intent supporting evidence & limitations'):
            table(intent['supporting_events'],200)
            st.write(intent['limitations'])
        st.markdown('**Outstanding uncertainties**')
        st.write(r['declared_uncertainties'] or 'None reported by backend; complete understanding is not established.')
    a,b,c=st.columns(3)
    score=r.get('clarity_confidence')
    a.metric('Backend clarity',f'{score:.1%}' if isinstance(score,(float,int)) else 'Unassessed')
    b.metric('Open evidence gaps',len(n['remaining_gaps']))
    c.metric('Controls clear','Yes' if r['controls_clear'] else 'No')
    st.caption('Clarity is the backend coverage score, not calibrated attacker-intent confidence. Reported sufficiency: '+str(r['evidence_sufficient']))
    with st.expander('View evidence timeline'):
        table(r['timeline'],350)
    with st.expander(f"View candidate controls · {len(r['candidate_controls'])} proposed"):
        table(r['candidate_controls']);st.caption('Recommendations only; no controls are executed.')
    with st.expander('View RAG readiness, structured profile & audit'):
        st.json(r['rag_readiness']);st.write(r['stage_b_validation_notes']);st.json(r['clarity_components']);st.json(r['audit_trail'])
    route=r.get('route_to')
    route_message={'layer_2':'Layer 2 · Further reasoning required','layer_3':'Layer 3 · Action planning recommended'}.get(route,'Routing unavailable')
    st.markdown(f'<div class="vd-route"><div class="vd-kicker">Next recommended step</div><strong>{route_message}</strong><div class="vd-desc">Backend routing decision · analyst review · no response executed</div></div>',unsafe_allow_html=True)
    # Dynamic text uses native Streamlit rendering; untrusted telemetry is never HTML.
    techniques=', '.join(t['technique_id'] for t in r['ttp_matches']) or 'no grounded technique matches'
    observed=', '.join(r['hosts']) or 'no identified machines'
    clear_controls=sum(c.get('clear_to_apply') is True for c in r['candidate_controls'])
    st.write(f'Observed telemetry on {observed} supports {techniques}. The backend proposed {len(r["candidate_controls"])} candidate control(s), of which {clear_controls} are marked clear to apply. {route_message}. See the separate advisory objective assessment; no confirmed malicious intent or APT attribution is established.')
    st.download_button('Export investigation report (JSON)',json.dumps(r,indent=2,ensure_ascii=False),file_name='verdict-investigation.json',mime='application/json')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--preview-stage-a':
        _,_,mode,out,start,end,*hosts=sys.argv
        if mode not in ('raw','normalize'):
            raise ValueError('Invalid preview mode')
        Path(out).write_text(json.dumps(preview_worker(mode,hosts,start,end),ensure_ascii=False,allow_nan=False,default=dataclasses.asdict),encoding='utf-8')
    else:
        main()
