"""Authority-boundary feasibility: native FastAPI, source AST, transparent baselines.

No novel algorithm is claimed. This is a falsification and novelty stress test.
"""
from __future__ import annotations
import ast, hashlib, importlib.util, itertools, json, pathlib, random, sys
from collections import defaultdict
from fastapi.testclient import TestClient
from native_app import create_app
ROOT = pathlib.Path(__file__).resolve().parent
PUBLIC = ('reserved', 'label')
ACTIONS = ('status','reserve1','reserve2')
ROLES = ('member','guest')


def source_dependencies():
    path=ROOT/'native_app.py'
    tree=ast.parse(path.read_text(encoding='utf-8'))
    ledger=next(x for x in tree.body if isinstance(x,ast.ClassDef) and x.name=='Ledger')
    targets={'status':'status', 'reserve':'reserve', 'quota':'quota_value'}
    facts={}
    for public_name,method in targets.items():
        node=next(x for x in ledger.body if isinstance(x,ast.FunctionDef) and x.name==method)
        fields=sorted({n.attr for n in ast.walk(node) if isinstance(n,ast.Attribute) and isinstance(n.value,ast.Name) and n.value.id=='self'})
        facts[public_name]={'method':method,'fields':fields,'line':node.lineno}
    return {'source_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'method_dependencies':facts,
            'public_fields':list(PUBLIC),'policy_source':'investigator supplied',
            'limitations':['direct self.field AST access only','no alias/call analysis','not independently selected']}


def plan_for(role,facts):
    allow={'member':{'status','reserve'},'guest':{'status'},'admin':{'status','reserve','quota'}}[role]
    result={}
    for op,fact in facts['method_dependencies'].items():
        deps=set(fact['fields'])
        if op not in allow: result[op]='DENY'
        elif op != 'reserve' and deps.issubset(PUBLIC): result[op]='LOCAL'
        else:result[op]='SOURCE_RPC'
    return result


def create_generated():
    facts=source_dependencies()
    plans={r:plan_for(r,facts) for r in ROLES}
    content='''"""Generated from Stage 74 native_app.py AST and an explicit access policy."""\n'''
    content+=f'PLANS = {plans!r}\n'
    content+='''from bridge_runtime import CompiledBridge\n\ndef make(client, role, initial_view):\n    return CompiledBridge(client, role, initial_view, PLANS[role])\n'''
    out=ROOT/'generated'/'exchange74_bridge.py'
    out.parent.mkdir(exist_ok=True)
    out.write_text(content,encoding='utf-8')
    return out,facts,plans


def load_generated(path):
    spec=importlib.util.spec_from_file_location('exchange74_generated',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def action(client,role,op):
    if op=='status': r=client.get('/status')
    elif op.startswith('reserve'):r=client.post('/reserve',json={'units':int(op[-1])},headers={'X-Role':role})
    elif op=='quota':r=client.get('/quota',headers={'X-Role':role})
    else: raise ValueError(op)
    return {'status':r.status_code,'body':r.json()}


def reference(quota, role, seq):
    app,ledger=create_app(quota)
    with TestClient(app) as client:
        observations=[action(client,role,op) for op in seq]
    return observations,ledger.status()


def evaluate_baseline(name,quota,role,seq,module):
    app,ledger=create_app(quota)
    with TestClient(app) as client:
        initial=ledger.status()
        if name=='source_proxy':
            results=[action(client,role,op) for op in seq]
            calls=len(seq); disclosure=0
            final=ledger.status()
        elif name=='generated':
            bridge=module.make(client,role,initial)
            results=[bridge.operate(op) for op in seq]
            calls=bridge.source_calls; disclosure=0
            final=bridge.status_view()
        elif name=='optimized_proxy':
            # Independently coded, fully informed hand-optimized RPC + public
            # status cache baseline. Does NOT invoke or import generated code.
            view=dict(initial);results=[];calls=0;disclosure=0
            for op in seq:
                if op=='status':
                    results.append({'status':200,'body':dict(view)})
                elif role=='guest':
                    results.append({'status':403,'body':{'detail':'reserve forbidden'}})
                else:
                    calls+=1
                    res=action(client,role,op)
                    results.append(res)
                    if res['status']==200:
                        view['reserved']=res['body']['reserved']
            final=view
        elif name=='local_projection':
            # A local adapter with no private quota cannot soundly guess
            # whether a member's reserve should succeed. This naive example
            # is included only to instantiate the lower-bound witness.
            view=dict(initial);results=[];calls=0;disclosure=0
            for op in seq:
                if op=='status':results.append({'status':200,'body':dict(view)})
                elif role=='guest':results.append({'status':403,'body':{'detail':'reserve forbidden'}})
                else:results.append({'status':200,'body':{'ok':False,'reserved':view['reserved']}})
            final=view
        elif name=='full_replica':
            # Accurate local simulation, but quota improperly disclosed to
            # member/guest in a client-held transfer payload.
            view=dict(initial);private_quota=quota;results=[];calls=0;disclosure=1
            for op in seq:
                if op=='status':results.append({'status':200,'body':dict(view)})
                elif role=='guest':results.append({'status':403,'body':{'detail':'reserve forbidden'}})
                else:
                    units=int(op[-1]);ok=private_quota>=units
                    if ok: private_quota-=units;view['reserved']+=units
                    results.append({'status':200,'body':{'ok':ok,'reserved':view['reserved']}})
            final=view
        else:raise ValueError(name)
    return {'observations':results,'public_final':final,'rpc_calls':calls,'private_quota_exported':bool(disclosure)}


def no_offline_witness():
    # Same export, different authorized action output. Exhausted witnesses
    # over quota states 0..3, member role, and a single reserve action.
    states=[(q,{'reserved':0,'label':'open'}) for q in range(4)]
    for i,(qa,pa) in enumerate(states):
        for qb,pb in states[i+1:]:
            if pa != pb: continue
            for op in ('reserve1','reserve2'):
                a,_=reference(qa,'member',(op,))
                b,_=reference(qb,'member',(op,))
                if a!=b:
                    return {'projection':pa,'state_a_hidden_quota':qa,'state_b_hidden_quota':qb,
                            'authorized_action':op,'native_a':a[0],'native_b':b[0],
                            'conclusion':'NO_DETERMINISTIC_OFFLINE_ADAPTER_FROM_PUBLIC_PROJECTION'}
    raise AssertionError('EXPECTED_OFFLINE_IMPOSSIBILITY_WITNESS_MISSING')


def run():
    module_path,facts,plans=create_generated()
    generated=load_generated(module_path)
    assert generated.PLANS==plans
    assert plans['member']=={'status':'LOCAL','reserve':'SOURCE_RPC','quota':'DENY'}
    assert plans['guest']=={'status':'LOCAL','reserve':'DENY','quota':'DENY'}
    cases=[(q,r,seq) for q in range(4) for r in ROLES for n in range(1,4) for seq in itertools.product(ACTIONS,repeat=n)]
    assert len(cases)==312
    names=['local_projection','full_replica','source_proxy','optimized_proxy','generated']
    stats={name:dict(traces=0,pass_traces=0,observations=0,match_observations=0,rpc_calls=0,private_exports=0) for name in names}
    mismatch={}; winners=[]
    for quota,role,seq in cases:
        ref,final=reference(quota,role,seq)
        for name in names:
            got=evaluate_baseline(name,quota,role,seq,generated)
            match=(got['observations']==ref and got['public_final']==final)
            st=stats[name];st['traces']+=1;st['pass_traces']+=int(match);st['observations']+=len(seq)
            st['match_observations']+=sum(a==b for a,b in zip(got['observations'],ref))
            st['rpc_calls']+=got['rpc_calls'];st['private_exports']+=int(got['private_quota_exported'])
            if not match and name not in mismatch:
                mismatch[name]={'quota':quota,'role':role,'sequence':list(seq),'reference':ref,
                                'baseline':got['observations'],'expected_final':final,'actual_final':got['public_final']}
    assert stats['generated']['pass_traces']==len(cases)
    assert stats['source_proxy']['pass_traces']==len(cases)
    assert stats['optimized_proxy']['pass_traces']==len(cases)
    assert stats['full_replica']['pass_traces']==len(cases)
    assert stats['local_projection']['pass_traces']<len(cases)
    assert stats['optimized_proxy']['rpc_calls']==stats['generated']['rpc_calls']
    assert stats['source_proxy']['rpc_calls']>stats['generated']['rpc_calls']
    assert stats['full_replica']['private_exports']==len(cases)
    # External source updates invalidate a local cache absent a coherence
    # contract. This is a negative stress-test, not an algorithm failure.
    app_external, ledger_external=create_app(2)
    with TestClient(app_external) as ext_client:
        bridge_external=generated.make(ext_client,'member',ledger_external.status())
        ledger_external.reserved=7  # independent source-side actor
        observed=bridge_external.operate('status')
        actual=action(ext_client,'member','status')
    assert observed!=actual
    external_counterexample={'source_mutation':'reserved changed from 0 to 7 by independent actor',
         'local_cached_status':observed,'native_status':actual,
         'lesson':'WITHOUT_INVALIDATION_OR_FRESHNESS, LOCAL_CACHE_NOT_CONTINUATION_SAFE'}
    # Native permission holds for nonadmin
    app,_=create_app(2)
    with TestClient(app) as client:
        assert action(client,'member','quota')['status']==403
        assert action(client,'guest','quota')['status']==403
    data={'protocol':'EXCHANGE_STAGE74_AUTHORITY_BOUNDARY_DIAGNOSTIC','version':'0.1',
          'source_facts':facts,'compiled_plans':plans,'cases':len(cases),'baselines':stats,
          'offline_counterexample':no_offline_witness(),'external_mutation_counterexample':external_counterexample,'first_mismatch':mismatch,
          'limitations':['investigator-built FastAPI app, not external validation',
             'source field dependencies inferred with limited direct-attribute AST pattern',
             'policy and handler-to-operation mapping supplied externally',
             'no concurrency or external mutation; local cached status may be stale',
             'operation outcomes may reveal a bit about hidden quota; no noninterference guarantee',
             'optimized proxy baseline matches generated adapter, so no superiority claim',
             'existing lens/view-update and access-control literature covers related mechanisms'],
          'verdict':'BOUNDED_FEASIBILITY_PASS_NO_FLAGSHIP_ADVANTAGE'}
    (ROOT/'results').mkdir(exist_ok=True)
    (ROOT/'results'/'STAGE74_RESULTS.json').write_text(json.dumps(data,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    print('STAGE74_NATIVE_FASTAPI_TRACES',len(cases))
    for k in names:print('STAGE74_BASELINE',k,stats[k])
    print('STAGE74_OFFLINE_WITNESS',json.dumps(data['offline_counterexample'],sort_keys=True))
    print('STAGE74_EXTERNAL_MUTATION_WITNESS',json.dumps(data['external_mutation_counterexample'],sort_keys=True))
    print('STAGE74_VERDICT',data['verdict'])
    return data
if __name__=='__main__':run()
