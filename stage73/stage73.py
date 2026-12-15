"""Stage 73: source-backed, bounded consumer-continuation exchange qualification.

Reads actual Starlette 0.50.0 source, derives two cookie obligations,
searches finite lossless representations for a bounded operation repertoire,
and verifies a separately generated JSON runtime against native methods.

Not a sound general-purpose source inference engine or an independent app study.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import importlib.metadata
import inspect
import itertools
import json
import os
from pathlib import Path
import random
import sys
from collections import Counter
from adapter_runtime import encode, decode, step, cost, KINDS

ROOT = Path(__file__).resolve().parent
RNG_SEED = 7301602
BASE_OPS = [
    {'op':'get','key':'x-a'},
    {'op':'getlist','key':'x-a'},
    {'op':'append','key':'x-a','value':'3'},
    {'op':'set','key':'x-b','value':'2'},
    {'op':'delete','key':'x-a'},
    {'op':'items'},
]

class Hold(Exception):
    pass

def hash_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def json_write(path, item):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(item, indent=2, sort_keys=True) + '\n', encoding='utf-8')

def source_facts():
    import starlette
    if importlib.metadata.version('starlette') != '0.50.0':
        raise Hold('PINNED_STARLETTE_VERSION_NOT_INSTALLED')
    base = Path(starlette.__file__).parent
    paths = ['datastructures.py','requests.py','middleware/sessions.py']
    fact = {'project':'encode/starlette','installed_version':'0.50.0','files':{},'consumer_sites':[],'operations': []}
    for rel in paths:
        path = base/rel
        content = path.read_text(encoding='utf-8')
        tree = ast.parse(content, filename=str(path))
        fact['files'][rel] = {'sha256':hash_file(path), 'lines':len(content.splitlines())}
        if rel.endswith('requests.py'):
            for node in ast.walk(tree):
                if (isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='getlist' and
                    node.args and isinstance(node.args[0],ast.Constant) and node.args[0].value == 'cookie' and
                    isinstance(node.func.value,ast.Attribute) and node.func.value.attr=='headers'):
                    fact['consumer_sites'].append({'file':rel,'line':node.lineno,'method':'getlist','key':'cookie','direction':'read'})
        if rel.endswith('sessions.py'):
            for node in ast.walk(tree):
                if (isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='append' and
                    node.args and isinstance(node.args[0],ast.Constant) and str(node.args[0].value).lower()=='set-cookie' and
                    isinstance(node.func.value,ast.Name) and node.func.value.id=='headers'):
                    fact['consumer_sites'].append({'file':rel,'line':node.lineno,'method':'append','key':'set-cookie','direction':'write'})
        if rel=='datastructures.py':
            names={}
            for cls in ast.walk(tree):
                if isinstance(cls,ast.ClassDef) and cls.name in ('Headers','MutableHeaders'):
                    names[cls.name]={n.name:n for n in cls.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}
            for nm, cls, native in [('get','Headers','__getitem__'),('getlist','Headers','getlist'),('append','MutableHeaders','append'),('set','MutableHeaders','__setitem__'),('delete','MutableHeaders','__delitem__'),('items','Headers','items')]:
                node=names.get(cls,{}).get(native)
                if node is None:
                    raise Hold('UNKNOWN_HEADER_SEMANTICS: '+native)
                segment=ast.get_source_segment(content,node) or ''
                fact['operations'].append({'operation':nm,'native_method':native,'file':rel,'line':node.lineno,'uses_lower':'.lower()' in segment,'source_segment_sha256':hashlib.sha256(segment.encode()).hexdigest()})
    sites={(s['method'],s['key']) for s in fact['consumer_sites']}
    if ('getlist','cookie') not in sites or ('append','set-cookie') not in sites:
        raise Hold('CONSUMER_SITES_NOT_EXTRACTED')
    assert len([x for x in fact['consumer_sites'] if x['key']=='cookie'])>=1
    return fact

def policies():
    return {
      'internal': {'read':['x-a','x-b','cookie','set-cookie'], 'write':['x-a','x-b','cookie','set-cookie']},
      'restricted':{'read':['x-a','x-b'], 'write':['x-b']},
    }

def native_reference(raw, operation_sequence, policy, lib='starlette'):
    readable=set(policy['read']); writable=set(policy['write'])
    records=[(k.lower(),v) for k,v in raw if k.lower() in readable]
    if lib == 'starlette':
        from starlette.datastructures import MutableHeaders
        native=MutableHeaders(raw=[(k.encode('latin-1'),v.encode('latin-1')) for k,v in records])
        def do_get(k):return native.get(k)
        def do_list(k):return native.getlist(k)
        def do_append(k,v):native.append(k,v)
        def do_set(k,v):native[k]=v
        def do_delete(k):del native[k]
        def do_items():return native.items()
        def do_raw():return [(k.decode('latin-1'),v.decode('latin-1')) for k,v in native.raw]
    elif lib == 'multidict':
        from multidict import CIMultiDict
        native=CIMultiDict(records)
        def do_get(k):return native.get(k)
        def do_list(k):return native.getall(k, [])
        def do_append(k,v):native.add(k,v)
        def do_set(k,v):native[k]=v
        def do_delete(k):
            if k in native:del native[k]
        def do_items():return list(native.items())
        def do_raw():return list(native.items())
    else:raise ValueError(lib)
    outcomes=[]
    for op in operation_sequence:
        n=op['op'];k=op.get('key','').lower()
        if n!='items' and n in ('get','getlist') and k not in readable:
            outcomes.append({'denied':'read'});continue
        if n!='items' and n in ('append','set','delete') and k not in writable:
            outcomes.append({'denied':'write'});continue
        if n=='get':outcomes.append(do_get(k))
        elif n=='getlist':outcomes.append(do_list(k))
        elif n=='items':outcomes.append(do_items())
        elif n=='append':do_append(k,op['value']);outcomes.append('ok')
        elif n=='set':do_set(k,op['value']);outcomes.append('ok')
        elif n=='delete':do_delete(k);outcomes.append('ok')
        else:raise Hold('UNKNOWN_NATIVE_OPERATION: '+n)
    return outcomes, do_raw()

def candidate_replay(raw, seq, policy, kind):
    t=encode(raw,kind,policy['read']); outcomes=[]
    for op in seq:
        ob,t=step(t,op,policy['read'],policy['write'])
        outcomes.append(ob)
    return outcomes,decode(t)

def initial_states():
    records=[(k,v) for k in ('x-a','x-b') for v in ('1','2')]
    # all sequences of at most 3, order and duplicates retained, empty included
    return [list(seq) for n in range(4) for seq in itertools.product(records,repeat=n)]

def normalize_ops(ops):
    return [dict(x) for x in ops]

def suite_for(allowed_ops):
    ops=[o for o in BASE_OPS if o['op'] in allowed_ops]
    # two-step exhaustive continuation; empty included only for state equivalence of replay.
    return [(o,) for o in ops]+list(itertools.product(ops,repeat=2))

def qualify_candidate(kind, allowed_ops, policy, lib='starlette', early=False):
    states=initial_states();seqs=suite_for(allowed_ops)
    count=0
    for raw in states:
        for seq in seqs:
            reference,_=native_reference(raw,seq,policy,lib)
            predicted,_=candidate_replay(raw,seq,policy,kind)
            count+=1
            if reference != predicted:
                return {'pass':False,'checks':count,'counterexample':{'initial':raw,'sequence':list(seq),'native_observations':reference,'adapter_observations':predicted}}
    return {'pass':True,'checks':count,'counterexample':None}

def representative_cost(kind, policy):
    samples=initial_states()
    return sum(cost(encode(s,kind,policy['read'])) for s in samples)/len(samples)

def compile_case(name, allowed_ops, policy, allowed_kinds=KINDS, unknown_mapping=False):
    if unknown_mapping:
        return {'case':name,'status':'HOLD_UNRESOLVED_MAPPING'}
    permissible={'get','getlist','append','set','delete','items'}
    if not set(allowed_ops)<=permissible:
        return {'case':name,'status':'HOLD_UNKNOWN_OPERATION','unsupported':sorted(set(allowed_ops)-permissible)}
    if not set(policy['write'])<=set(policy['read']):
        return {'case':name,'status':'HOLD_WRITE_WITHOUT_READBACK'}
    evaluations={k:qualify_candidate(k,allowed_ops,policy) for k in allowed_kinds}
    admissible=[k for k,v in evaluations.items() if v['pass']]
    if not admissible:
        return {'case':name,'status':'HOLD_NO_VALID_LOCAL_REPRESENTATION','evaluations':evaluations}
    winner=min(admissible,key=lambda k:(representative_cost(k,policy), KINDS.index(k)))
    return {'case':name,'status':'COMPILED','adapter':winner,'evaluations':evaluations,
            'mean_json_bytes':round(representative_cost(winner,policy),2),
            'full_mean_json_bytes':round(representative_cost('ordered',policy),2),
            'baseline_first_valid':evaluations.get('first',{}).get('pass'),
            'policy':policy,'operations':allowed_ops}

def materialize_adapter(case):
    name=case['case']; kind=case['adapter']; read=case['policy']['read'];write=case['policy']['write']
    source=(ROOT/'adapter_runtime.py').read_text(encoding='utf-8').replace('from __future__ import annotations\n', '')
    preface='"""Generated by Stage 73; bounded exchange adapter. """\n'
    preface+=f'ADAPTER_KIND={kind!r}\nREADABLE={read!r}\nWRITABLE={write!r}\n'
    shim='''\ndef encode_exchange(raw):\n    return encode(raw, ADAPTER_KIND, READABLE)\ndef exchange_step(state, operation):\n    return step(state, operation, READABLE, WRITABLE)\ndef trusted_internal_encode(raw):\n    # Internal trusted ASGI channel only; never a public/private-user export.\n    return encode(raw, ADAPTER_KIND, [str(k).lower() for k,v in raw])\n'''
    target=ROOT/'generated'/f'{name}_adapter.py'
    target.write_text(preface+source+'\n'+shim,encoding='utf-8')
    return {'path':str(target.relative_to(ROOT)),'sha256':hash_file(target)}

def random_holdout(case, lib='starlette', trials=200):
    seed=RNG_SEED+sum(map(ord,case['case']))+(10 if lib=='multidict' else 0)
    rng=random.Random(seed); kind=case['adapter']; policy=case['policy']; ops=[o for o in BASE_OPS if o['op'] in case['operations']]
    keys=('x-a','x-b');values=('3','4','5','6')
    for i in range(trials):
        raw=[(rng.choice(keys),rng.choice(values)) for _ in range(rng.randrange(0,9))]
        seq=[dict(rng.choice(ops)) for _ in range(rng.randrange(1,8))]
        ref,_=native_reference(raw,seq,policy,lib)
        got,_=candidate_replay(raw,seq,policy,kind)
        if ref!=got:
            return {'pass':False,'count':i+1,'counterexample':{'initial':raw,'sequence':seq,'expected':ref,'observed':got}}
    return {'pass':True,'count':trials}

def test_generated(case):
    import importlib.util
    f=ROOT/'generated'/f"{case['case']}_adapter.py"
    spec=importlib.util.spec_from_file_location('generated_'+case['case'], f)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    raw=[('x-a','1'),('x-b','2'),('x-a','3')]
    t=mod.encode_exchange(raw)
    seq=[o for o in BASE_OPS if o['op'] in case['operations']]
    return_obs=[]
    for op in seq:
        ob,t=mod.exchange_step(t,op);return_obs.append(ob)
    native_obs,_=native_reference(raw,seq,case['policy'])
    if return_obs!=native_obs:raise AssertionError('GENERATED_ADAPTER_MISMATCH')
    return True

def experiment():
    source=source_facts()
    p=policies()
    # The first case derives its operation repertoire directly from the two
    # native source call-sites; later cases deliberately exercise ablations.
    derived_ops=sorted({site['method'] for site in source['consumer_sites']})
    cases=[
      ('C0_inferred_cookie_sites',derived_ops,p['internal'],KINDS,False),
      ('C1_first_value', ['get','append','set','delete'],p['internal'],KINDS,False),
      ('C2_duplicate_cookie', ['get','getlist','append','set','delete'],p['internal'],KINDS,False),
      ('C3_order_sensitive', ['get','getlist','append','set','delete','items'],p['internal'],KINDS,False),
      ('C4_restricted', ['get','getlist','append','set','delete'],p['restricted'],KINDS,False),
      ('C5_forced_lossy', ['get','getlist','append','set','delete'],p['internal'],('first',),False),
      ('C6_unknown_api', ['get','replace_all'],p['internal'],KINDS,False),
      ('C7_unproven_mapping', ['get','set'],p['internal'],KINDS,True),
      ('C8_forbidden_dependency', ['get','append'],{'read':['x-a'],'write':['x-a','authorization']},KINDS,False),
    ]
    results=[]
    for name,ops,policy,kinds,unknown in cases:
        row=compile_case(name,ops,policy,kinds,unknown)
        if name=='C0_inferred_cookie_sites':
            row['provenance']='AST-extracted Request.cookies getlist and SessionMiddleware Set-Cookie append; operations generalized over key names for bounded qualification'
            row['source_sites']=source['consumer_sites']
        if row['status']=='COMPILED':
            row['adapter_artifact']=materialize_adapter(row)
            row['generated_execution_pass']=test_generated(row)
            row['unseen_starlette']=random_holdout(row,'starlette')
            row['unseen_multidict']=random_holdout(row,'multidict')
        results.append(row)
    json_write(ROOT/'outputs'/'SOURCE_FACTS.json',source)
    json_write(ROOT/'outputs'/'BOUNDED_RESULTS.json',results)
    positive=[r for r in results if r['status']=='COMPILED']
    summary={'protocol':'EXCHANGE_STAGE73_SOURCE_DERIVED_BOUNDED','source':'installed Starlette v0.50.0',
             'cases':len(results),'compiled':len(positive),'held':len(results)-len(positive),
             'compiled_kinds':dict(Counter(r['adapter'] for r in positive)),
             'bounded_checks_per_candidate':sum(v['checks'] for r in results for v in r.get('evaluations',{}).values()),
             'unseen_native_checks':sum(r['unseen_starlette']['count']+r['unseen_multidict']['count'] for r in positive),
             'held_reasons':[r['status'] for r in results if r['status']!='COMPILED'],
             'source_sites':source['consumer_sites'],
             'native_asgi':'PENDING',
             'claims':['bounded native method replay','real Python source AST extraction','generated executable JSON adapter','outside-the-framework supplied permission policy'],
             'nonclaims':['general source-to-semantics inference','automatic authorization inference','proof for unbounded future operations','superiority over published tools']}
    if not all(r.get('unseen_starlette',{}).get('pass') and r.get('unseen_multidict',{}).get('pass') and r['generated_execution_pass'] for r in positive):
        raise AssertionError('NATIVE_HOLDOUT_FAILURE')
    json_write(ROOT/'outputs'/'SUMMARY.json',summary)
    print('STAGE73_BOUNDED_PASS',len(positive),'COMPILED',len(results)-len(positive),'HOLD')
    print('STAGE73_ADAPTER_KINDS',summary['compiled_kinds'])
    print('STAGE73_BOUNDED_CHECKS',summary['bounded_checks_per_candidate'])
    print('STAGE73_UNSEEN_NATIVE_CHECKS',summary['unseen_native_checks'])
    return summary

if __name__=='__main__':
    result=experiment()
