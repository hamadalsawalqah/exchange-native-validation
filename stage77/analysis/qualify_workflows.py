#!/usr/bin/env python3
"""Read-only, pinned-source evidence for connected API workflow *candidates*.

No authorization or runtime correctness is inferred from AST links alone.
"""
import argparse
import ast
import hashlib
import json
import pathlib
import re
import subprocess
import zipfile
from collections import Counter

COMMITS = {
    'pretix': '273216bcca630f5a9357b65dd9408221918714a9',
    'inventree': '65d5e35f8262f48366dfde889e8aebb2ef44e1b5',
}
ANCHORS = {
    'pretix': ('src/pretix/api/auth/permission.py', 'EventPermission.has_permission', 51),
    'inventree': ('src/backend/InvenTree/stock/api.py', 'StockApiMixin.get_queryset', 1213),
}


def digest(b): return hashlib.sha256(b).hexdigest()


def load_frozen(path):
    with zipfile.ZipFile(path) as z:
        if z.testzip() is not None:
            raise ValueError('FROZEN_ARCHIVE_CRC_FAIL')
        m=json.loads(z.read('SHA256_MANIFEST.json'))
        for name, expected in m.items():
            if digest(z.read(name)) != expected:
                raise ValueError('STAGE76_ARTIFACT_DIGEST_MISMATCH: '+name)
        pinned=json.loads(z.read('STAGE76_PINNED_SOURCE_AST.json'))
        audit=json.loads(z.read('STAGE76_AUDIT.json'))
    if pinned['verdict']!='PINNED_SOURCE_AST_LOCATIONS_VERIFIED_NO_NATIVE_SEMANTICS':
        raise ValueError('UNQUALIFIED_PINNED_INPUT')
    if pinned['role_records_verified'] != 18 or pinned['distinct_functions_verified'] != 15:
        raise ValueError('FROZEN_SELECTION_CHANGED')
    if audit['selected_to_selected_direct_local_call_edges'] != 0:
        raise ValueError('FROZEN_EDGE_COUNT_CHANGED')
    for x in pinned['records']:
        if x['commit'] != COMMITS[x['source_id']]:
            raise ValueError('FROZEN_SOURCE_COMMIT_MISMATCH')
    return pinned, audit


def git_head(root):
    p = subprocess.run(['git','-C',str(root),'rev-parse','HEAD'],capture_output=True,text=True,check=True)
    return p.stdout.strip()


def validate_checkout(root, key):
    if git_head(root) != COMMITS[key]:
        raise ValueError('PINNED_COMMIT_MISMATCH_'+key)
    x = subprocess.run(['git','-C',str(root),'status','--porcelain'],capture_output=True,text=True,check=True)
    if x.stdout.strip():
        raise ValueError('SOURCE_NOT_CLEAN_'+key)


def parse_file(root, rel):
    f = root/rel
    raw=f.read_bytes()
    # No silent omission of syntax problems in selected source.
    t=ast.parse(raw.decode('utf-8-sig'),filename=rel)
    return t,raw


def nodes(tree):
    def go(node, parts):
        if isinstance(node,(ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            q='.'.join(parts+[node.name])
            yield q,node
            parts=parts+[node.name]
        for n in ast.iter_child_nodes(node):
            yield from go(n,parts)
    yield from go(tree,[])


def getnode(tree, name, line=None):
    hits=[n for q,n in nodes(tree) if q==name and (line is None or n.lineno==line)]
    if len(hits)!=1:
        raise ValueError('AST_ANCHOR_NOT_UNIQUE: '+name+' '+str(line))
    return hits[0]


def ast_expr(n):
    try:return ast.unparse(n)
    except (AttributeError,TypeError,ValueError):return type(n).__name__


def calls_in(n):
    return sorted(set(ast_expr(x.func) for x in ast.walk(n) if isinstance(x,ast.Call)))


def method_names(n):
    return sorted(x.name for x in n.body if isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef)))


def literals(n):
    return [x.value for x in ast.walk(n) if isinstance(x,ast.Constant) and isinstance(x.value,str)]


def line_ref(rel, line, raw):
    return {'path':rel,'line':line,'source_sha256':digest(raw)}


def anchor_check(root, key, frozen):
    rel,name,line=ANCHORS[key]
    matching=[r for r in frozen['records'] if r['source_id']==key and r['actual_qualified_name']==name]
    # The same frozen AST function may occur under two role labels; do not treat
    # that as two independent sources. Verify all duplicates agree byte-for-byte.
    if not matching or any(r['line']!=line or r['sha256']!=matching[0]['sha256'] or r['uid']!=matching[0]['uid'] for r in matching):
        raise ValueError('FROZEN_ANCHOR_MISMATCH: '+key)
    tree,raw=parse_file(root,rel)
    if digest(raw)!=matching[0]['sha256']:
        raise ValueError('FROZEN_SOURCE_BYTES_MISMATCH: '+key)
    n=getnode(tree,name,line)
    return {'anchor':name, 'location':line_ref(rel,line,raw), 'calls':calls_in(n),
            'has_branch':any(isinstance(x,(ast.If,ast.IfExp,ast.Match)) for x in ast.walk(n))}


def interesting_classes(tree,raw,rel,pred,limit=24):
    out=[]
    for q,n in nodes(tree):
        if not isinstance(n,ast.ClassDef) or not pred(q,n):continue
        out.append({'name':q,'location':line_ref(rel,n.lineno,raw),
                    'bases':[ast_expr(b) for b in n.bases],
                    'methods':method_names(n),
                    'serializer_refs':sorted(set(ast_expr(x.value) for x in n.body if isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id in ('serializer_class','queryset','permission_classes') for t in x.targets))),
                    'evidence_kind':'CLASS_AST_ONLY_NOT_RUNTIME_CONTRACT'})
    return sorted(out,key=lambda x:(x['location']['path'],x['location']['line']))[:limit]


def find_settings_permission(root):
    rel='src/pretix/settings.py'
    tree,raw=parse_file(root,rel)
    occurrences=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Constant) and node.value == 'pretix.api.auth.permission.EventPermission':
            occurrences.append(line_ref(rel,node.lineno,raw))
    # This is a declarative source relationship; it does NOT establish runtime policy outcome.
    return occurrences


def pretix_candidates(root):
    base=root/'src/pretix/api/views'
    out=[]
    for p in sorted(base.rglob('*.py')):
        rel=p.relative_to(root).as_posix()
        if 'test' in p.parts:continue
        tree,raw=parse_file(root,rel)
        def pred(q,n):
            bs=' '.join(ast_expr(b) for b in n.bases).lower()
            return ('order' in q.lower()) and (any(t in bs for t in ('viewset','api','mixin')) or any(m in method_names(n) for m in ('create','update','retrieve','list','destroy')))
        out += interesting_classes(tree,raw,rel,pred,limit=20)
    return sorted(out,key=lambda x:(x['location']['path'],x['location']['line']))[:24]


def pretix_test_candidates(root):
    base=root/'src/tests/api'
    out=[]
    if not base.exists():return out
    for p in sorted(base.rglob('test*order*.py')):
        rel=p.relative_to(root).as_posix()
        tree,raw=parse_file(root,rel)
        for q,n in nodes(tree):
            if not isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) or not n.name.startswith('test_'):continue
            calls=calls_in(n)
            has_read=any(re.search(r'\.(get|retrieve)\b',x) for x in calls)
            has_write=any(re.search(r'\.(post|put|patch|delete)\b',x) for x in calls)
            if has_read and has_write:
                out.append({'name':q,'location':line_ref(rel,n.lineno,raw),
                            'read_write_call_syntax':True,'native_executed':False})
    return out[:24]


def inventree_candidates(root):
    rel='src/backend/InvenTree/stock/api.py'
    tree,raw=parse_file(root,rel)
    out=interesting_classes(tree,raw,rel,
           lambda q,n: any('StockApiMixin' in ast_expr(b) for b in n.bases),limit=40)
    # A direct AST base expression is a genuine syntactic class-inheritance link.
    for x in out:
        x['direct_stock_api_mixin_base']=True
        x['contextual_inference']='Subclass of source-qualified StockApiMixin, not proof of principal-dependent permission'
    return out


def inventree_test_candidates(root):
    base=root/'src/backend/InvenTree/stock'
    out=[]
    if not base.exists():return out
    for p in sorted(base.rglob('*test*.py')):
        rel=p.relative_to(root).as_posix()
        tree,raw=parse_file(root,rel)
        for q,n in nodes(tree):
            if not isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) or not n.name.startswith('test_'):continue
            calls=calls_in(n)
            has_read=any(re.search(r'\.(get|retrieve)\b',x) for x in calls)
            has_write=any(re.search(r'\.(post|put|patch|delete)\b',x) for x in calls)
            if has_read and has_write:
                out.append({'name':q,'location':line_ref(rel,n.lineno,raw),
                            'read_write_call_syntax':True,'native_executed':False})
    return out[:24]


def compile_evidence(frozen, pretix_root, inventree_root):
    roots={'pretix':pathlib.Path(pretix_root),'inventree':pathlib.Path(inventree_root)}
    for k,v in roots.items(): validate_checkout(v,k)
    p=roots['pretix'];i=roots['inventree']
    pretix_anchor=anchor_check(p,'pretix',frozen)
    inventree_anchor=anchor_check(i,'inventree',frozen)
    pretix_permission_setting=find_settings_permission(p)
    pretix_views=pretix_candidates(p)
    inv_views=inventree_candidates(i)
    ptests=pretix_test_candidates(p);itests=inventree_test_candidates(i)
    has_candidate = bool(pretix_views or inv_views)
    result={
      'schema':'EXCHANGE_STAGE77_PINNED_WORKFLOW_CANDIDATES_V1',
      'input_frozen_role_records':18,
      'frozen_selected_role_labels_preserved':True,
      'commits':COMMITS,
      'pretix':{'permission_anchor':pretix_anchor,
                'global_permission_reference':pretix_permission_setting,
                'order_api_class_candidates':pretix_views,
                'read_write_test_candidates':ptests,
                'link_status':'SETTINGS_REFERENCE_PLUS_CLASS_CANDIDATES_NOT_VALIDATED_RUNTIME_PATH'},
      'inventree':{'queryset_anchor':inventree_anchor,
                  'direct_stock_api_subclass_candidates':inv_views,
                  'read_write_test_candidates':itests,
                  'link_status':'DIRECT_INHERITANCE_SYNTAX_NOT_AUTHORIZATION_PROOF'},
      'next_native_obligations':[
         'Locate routed endpoint and actual runtime permission decision for selected principal',
         'Execute authorized write and read continuation against persistent source state',
         'Execute denied request and verify no unauthorized state changes or exports',
         'Inject out-of-band source mutation and test stale/local adapter divergence',
         'Freeze lossy exchange representation and give equal source/policy to a fully informed proxy and lens baseline'
      ],
      'native_application_tests_executed':0,'exchange_adapters_generated':0,
      'verdict':'CONNECTED_SOURCE_CANDIDATES_ONLY_NATIVE_SEMANTICS_PENDING' if has_candidate else 'NO_WORKFLOW_CLASS_CANDIDATES_FOUND',
      'limitations':['Static AST and explicit settings/inheritance evidence only; no runtime dispatch validation.',
        'Order/stock functions and tests are candidates, not a statistically representative sample.',
        'No source-side schema evolution/change pair or adapter synthesis is demonstrated.',
        'The Stage 75/76 selected function list was not replaced with this targeted cohort.']}
    return result


def write_results(result, out):
    out.mkdir(parents=True,exist_ok=True)
    b=(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
    (out/'CONNECTED_WORKFLOW_CANDIDATES.json').write_bytes(b)
    lines=[
       '# Stage 77 evidence assessment','',
       'Commit-qualified, AST-derived candidate connectivity only; not native policy evidence.','',
       'pretix: %d global default-permission references; %d order-view class candidates; %d read/write test candidates.' % (
         len(result['pretix']['global_permission_reference']),len(result['pretix']['order_api_class_candidates']),len(result['pretix']['read_write_test_candidates'])),
       'InvenTree: %d direct StockApiMixin subclass candidates; %d read/write test candidates.' % (
         len(result['inventree']['direct_stock_api_subclass_candidates']),len(result['inventree']['read_write_test_candidates'])),
       '', 'No native semantic triplets and no generated exchange adapters are claimed.',
       'A fully informed conventional proxy is a mandatory comparator in the subsequent native test.','']
    (out/'ASSESSMENT.md').write_text('\n'.join(lines),encoding='utf-8')
    hashes={name:digest((out/name).read_bytes()) for name in ('CONNECTED_WORKFLOW_CANDIDATES.json','ASSESSMENT.md')}
    (out/'SHA256_MANIFEST.json').write_text(json.dumps(hashes,indent=2,sort_keys=True)+'\n')
    return hashes


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--frozen',type=pathlib.Path,required=True)
    ap.add_argument('--pretix',type=pathlib.Path,required=True)
    ap.add_argument('--inventree',type=pathlib.Path,required=True)
    ap.add_argument('--output',type=pathlib.Path,required=True)
    a=ap.parse_args()
    frozen, prior=load_frozen(a.frozen)
    result=compile_evidence(frozen,a.pretix,a.inventree)
    write_results(result,a.output)
    print('STAGE77_PINNED_SOURCE_CANDIDATES_PASS',
          len(result['pretix']['order_api_class_candidates']),
          len(result['inventree']['direct_stock_api_subclass_candidates']))
    print('STAGE77_NATIVE_SEMANTIC_VERDICT',result['verdict'])

if __name__=='__main__':main()
