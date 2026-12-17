#!/usr/bin/env python3
"""At pinned Git SHA, verify that frozen selected functions exist at recorded locations.

This produces AST-source provenance and cautious features; no policy proof.
"""
import argparse
import ast
import hashlib
import json
import pathlib
import subprocess
from stage76_audit import load_inputs, verify_selection, canonical, is_test_path


def qnodes(tree):
    def recur(node,parents):
        if isinstance(node,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)):
            q='.'.join(parents+[node.name])
            yield q,node
            parents=parents+[node.name]
        for child in ast.iter_child_nodes(node):
            # Descend into syntax, including nested function statements.
            yield from recur(child,parents)
    return list(recur(tree,[]))


def call_strings(node):
    calls=[]
    for c in ast.walk(node):
        if not isinstance(c,ast.Call):continue
        try:
            s=ast.unparse(c.func)
        except Exception:s='UNKNOWN'
        if s not in calls: calls.append(s)
    return sorted(calls)


def locate_function(tree, expected, line):
    # The Stage 75 inventory sometimes emits only the leaf name of a nested function.
    # Recorded source line + leaf name is sufficiently precise for provenance,
    # without pretending to have reconstructed its lexical scope.
    leaf=expected.split('.')[-1]
    hits=[(q,n) for q,n in qnodes(tree) if n.lineno==line and n.name==leaf]
    if len(hits)!=1:
        raise ValueError('PINNED_FUNCTION_MISMATCH '+expected+' line='+str(line)+' possible='+str([(q,n.lineno) for q,n in qnodes(tree) if n.name==leaf][:10]))
    q,n=hits[0]
    if '.' in expected and not q.endswith(expected):
        raise ValueError('PINNED_FUNCTION_QUALNAME_MISMATCH '+expected+' found='+q)
    return q,n

def provenance(root, commit, selected):
    got=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()
    if got!=commit:raise ValueError('SOURCE_COMMIT_MISMATCH '+str(root)+' '+got)
    dirty=subprocess.check_output(['git','-C',str(root),'status','--porcelain'],text=True).strip()
    if dirty:raise ValueError('SOURCE_NOT_CLEAN '+str(root))
    records=[]
    for x in selected:
        file=root/x['path']
        if not file.is_file():raise ValueError('SOURCE_FILE_NOT_FOUND '+str(file))
        blob=file.read_bytes()
        content=blob.decode('utf-8-sig')
        tree=ast.parse(content,filename=str(file))
        qualified_name,n=locate_function(tree,x['function'],x['line'])
        calls=call_strings(n)
        has_raised=any(isinstance(v,ast.Raise) for v in ast.walk(n))
        has_branch=any(isinstance(v,(ast.If,ast.IfExp,ast.Match)) for v in ast.walk(n))
        has_guard_call=any('permission' in c.lower() or 'is_allowed' in c or 'check_user_permission' in c for c in calls)
        records.append({
            'source_id':x['source_id'],'commit':commit,'path':x['path'],'sha256':hashlib.sha256(blob).hexdigest(),
            'function':x['function'],'actual_qualified_name':qualified_name,'line':x['line'],'uid':x['uid'],'frozen_role':x['type'],
            'is_test':is_test_path(x['path']),
            'function_kind':type(n).__name__,
            'has_conditional_syntax':has_branch,'has_raise_syntax':has_raised,
            'security_named_call_seen':has_guard_call,
            'call_expressions':calls[:100],
            'syntax_only':True,
            'native_policy_validated':False,
            'continuation_validated':False,
        })
    return records


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--evidence',type=pathlib.Path,required=True)
    ap.add_argument('--pretix',type=pathlib.Path,required=True)
    ap.add_argument('--inventree',type=pathlib.Path,required=True)
    ap.add_argument('--output',type=pathlib.Path,required=True)
    args=ap.parse_args()
    data=load_inputs(args.evidence.read_bytes()); verify_selection(data)
    out=[]
    for rid,root in [('pretix',args.pretix),('inventree',args.inventree)]:
        selected=[x for x in data['selected'] if x['source_id']==rid]
        out+=provenance(root,data['acquisition'][rid]['commit'],selected)
    o={'schema':'STAGE76_PINNED_SOURCE_AST_EVIDENCE_V1','records':out,
       'role_records_verified':len(out),'distinct_functions_verified':len(set((x['source_id'],x['uid']) for x in out)),
       'verdict':'PINNED_SOURCE_AST_LOCATIONS_VERIFIED_NO_NATIVE_SEMANTICS',
       'limitations':['Git commit, paths and AST locations checked; permission semantics not inferred.','Call strings are syntactic; native continuation and adapters not executed.']}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(canonical(o),encoding='utf-8')
    print('STAGE76_PINNED_SOURCE_AST_PASS',len(out))

if __name__=='__main__':main()
