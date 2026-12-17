#!/usr/bin/env python3
"""Stage 76: conservative, reproducible audit of Stage 75 selected functions.

This does NOT infer authorization semantics or executable exchange adapters.
"""
import argparse
import ast
import collections
import csv
import hashlib
import io
import json
import pathlib
import sys
import zipfile
from collections import defaultdict

ROLE_ORDER = ('authorization', 'mutation', 'consumer')
OUTPUT_SCHEMA = 'EXCHANGE_STAGE76_CONNECTED_CHALLENGE_AUDIT_V1'


def sha256(blob):
    return hashlib.sha256(blob).hexdigest()


def canonical(obj):
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + '\n'


def is_test_path(p):
    parts = p.lower().replace('\\', '/').split('/')
    base = parts[-1]
    return any(part in {'tests', 'test'} for part in parts) or base.startswith('test_') or base.endswith('_test.py')


def load_inputs(blob):
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        def j(n):
            return json.loads(z.read(n))
        return {
            'acquisition': j('results/STAGE75_ACQUISITION.json'),
            'qualification': j('results/STAGE75_QUALIFICATION.json'),
            'inventory': j('results/STAGE75_STATIC_INVENTORY.json'),
            'selected': j('results/STAGE75_SELECTED.json'),
            'protocol': j('PREDECLARED_CORPUS.json'),
            'protocol_sha256': sha256(z.read('PREDECLARED_CORPUS.json')),
            'uploaded_archive_sha256': sha256(blob),
        }


def verify_selection(inputs):
    a, s, q = inputs['inventory'], inputs['selected'], inputs['qualification']
    if q['candidate_rows'] != len(a) or q['selected_count'] != len(s):
        raise ValueError('STAGE75_COUNTS_NOT_CONSISTENT')
    if inputs['protocol_sha256'] != q['predeclared_sha256']:
        raise ValueError('STAGE75_PREDECLARATION_HASH_MISMATCH')
    if len(set((x['source_id'], x['uid']) for x in a)) != len(a):
        raise ValueError('STAGE75_DUPLICATE_INVENTORY_UID')
    expected = []
    for src in inputs['protocol']['sources']:
        rid = src['id']
        source_items = [x for x in a if x['source_id'] == rid]
        if len(source_items) != q['source_reports'][rid]['eligible_function_count']:
            raise ValueError('STAGE75_ELIGIBLE_FUNCTION_COUNT_MISMATCH_' + rid)
        if inputs['acquisition'][rid]['commit'] != q['source_reports'][rid]['commit']:
            raise ValueError('STAGE75_COMMIT_MISMATCH_' + rid)
        for role in ROLE_ORDER:
            qualified = sorted((x for x in source_items if x['signals'][role]), key=lambda x:x['uid'])
            if len(qualified) != q['source_reports'][rid]['candidate_signals'][role]:
                raise ValueError('STAGE75_ROLE_COUNT_MISMATCH_' + rid + '_' + role)
            for x in qualified[:inputs['protocol']['selection']['per_repo_per_type']]:
                expected.append({
                    'source_id': rid, 'uid': x['uid'], 'path': x['file'],
                    'function': x['function'], 'line': x['line'],
                    'type': role, 'signals': x['signals'][role]
                })
    # Preserve Stage 75's role ordering: source, authorization, mutation, consumer.
    if expected != s:
        raise ValueError('STAGE75_SELECTION_RULE_NOT_REPRODUCED')
    return True


def tokens(calls):
    """Only concrete method/function targets, not generic get()/list()/assertX()."""
    for c in calls:
        if not c or not isinstance(c, str):
            continue
        if c.startswith('.'):
            continue
        # Retain exact AST-derived call syntax; this is NOT a points-to analysis.
        yield c


def static_edges(inventory, selected):
    # Deliberately narrow: only locally resolvable call strings are linked.
    by_source_file = defaultdict(list)
    for x in inventory:
        by_source_file[(x['source_id'], x['file'])].append(x)
    selected_keys = {(x['source_id'], x['uid']) for x in selected}
    edges = []
    for group in by_source_file.values():
        by_name = defaultdict(list)
        for x in group:
            by_name[x['function']].append(x)
            by_name[x['function'].split('.')[-1]].append(x)
        # Dedup lookup candidates by uid, as both paths can coincide.
        for x in group:
            for call in tokens(x['calls']):
                candidates = []
                if call.startswith('self.'):
                    member = call.split('.',1)[1]
                    if '.' in x['function']:
                        sibling = x['function'].rsplit('.',1)[0] + '.' + member
                        candidates = by_name[sibling]
                elif '.' not in call:
                    candidates = by_name[call]
                # Do not guess destinations for arbitrary variable.attribute calls.
                candidates = {r['uid']:r for r in candidates}
                if len(candidates) != 1:
                    continue
                y = next(iter(candidates.values()))
                if x['uid'] == y['uid']:
                    continue
                edges.append({
                    'source_id':x['source_id'], 'from_uid':x['uid'], 'to_uid':y['uid'],
                    'from_function':x['function'], 'to_function':y['function'],
                    'file':x['file'], 'call':call,
                    'both_in_frozen_selection': (x['source_id'],x['uid']) in selected_keys and (y['source_id'],y['uid']) in selected_keys,
                    'classification':'SYNTACTIC_DIRECT_LOCAL_CALL_NOT_EXECUTION_OR_AUTHORITY_PROOF'
                })
    return sorted(edges,key=lambda e:(e['source_id'],e['file'],e['from_uid'],e['to_uid'],e['call']))


def signal_evidence(item):
    role = item['type']
    markers = set(item['signals'])
    # These are evidence levels, not ground-truth labels.
    if is_test_path(item['path']):
        return ('TEST_FUNCTION_ROLE_HEURISTIC','Test code is evidence of an example, not a production authorization/mutation contract.')
    if role == 'authorization':
        if 'has_permission' in markers:
            return ('PERMISSION_NAMED_SIGNAL','Named permission function; policy condition and scope still unverified.')
        return ('GENERIC_QUERYSET_SIGNAL','get_queryset/lock-target is not authorization proof.')
    if role == 'mutation':
        if any(m in markers for m in ('save','bulk_create','delete','perform_destroy')):
            return ('MUTATION_NAMED_SIGNAL','Persistence-related call; entity/write behavior still unverified.')
        return ('GENERIC_MUTATION_SIGNAL','Generic create/update/post may represent a test or unrelated API.')
    return ('GENERIC_CONSUMER_SIGNAL','Read/assert/list/get signal does not establish an exchange consumer.')


def run(inputs):
    verify_selection(inputs)
    inventory = inputs['inventory']
    selected = inputs['selected']
    rows = []
    grouped = defaultdict(set)
    for x in selected:
        status, rationale = signal_evidence(x)
        grouped[x['source_id']].add(x['uid'])
        rows.append({**x, 'test_source':is_test_path(x['path']), 'qualification':status,
                     'rationale':rationale, 'native_semantics_verified':False,
                     'exchange_boundary_verified':False, 'authorization_policy_verified':False})
    edges = static_edges(inventory,selected)
    selected_edges = [e for e in edges if e['both_in_frozen_selection']]
    duplicate_roles = defaultdict(list)
    for x in selected:
        duplicate_roles[(x['source_id'],x['uid'])].append(x['type'])
    multi_roles = [dict(source_id=k[0],uid=k[1],roles=v) for k,v in duplicate_roles.items() if len(v)>1]
    test_entries = sum(x['test_source'] for x in rows)
    report = {
        'schema':OUTPUT_SCHEMA,
        'input_archive_sha256':inputs['uploaded_archive_sha256'],
        'frozen_predeclaration_sha256':inputs['protocol_sha256'],
        'frozen_commits':{k:v['commit'] for k,v in sorted(inputs['acquisition'].items())},
        'stage75_rule_reproduced':True,
        'indexed_functions':len(inventory),
        'selected_role_records':len(selected),
        'selected_unique_functions':len(duplicate_roles),
        'selected_test_role_records':test_entries,
        'multiple_role_functions':multi_roles,
        'source_role_counts': {k:dict(collections.Counter(x['type'] for x in rows if x['source_id']==k)) for k in sorted(grouped)},
        'same_file_syntactic_call_edges_all_inventory':len(edges),
        'selected_to_selected_direct_local_call_edges':len(selected_edges),
        'selected_direct_edges': selected_edges,
        'unverified_role_count':len(rows),
        'native_semantics_verified':False,
        'authorized_exchange_adapters_generated':0,
        'native_application_traces_executed':0,
        'causal_operation_triplets_verified':0,
        'verdict':'STAGE75_SELECTION_REPRODUCED_ROLES_NOT_SEMANTICALLY_QUALIFIED',
        'limitations':[
            'Selected role labels are lexical AST hints, not validated authorization/mutation/consumer semantics.',
            'Multiple roles on the same function do not constitute independent examples.',
            'Direct call candidates cover only unambiguous local syntax; dynamic dispatch and imported functions are unresolved.',
            'No native execution, schema evolution pair, policy proof, or continuation-preserving transformation is shown.',
            'No selected case should be silently replaced to improve success rate. Prospective follow-up criteria must be frozen separately.'
        ]
    }
    return report,rows


def write_report(out,report,rows):
    out.mkdir(parents=True,exist_ok=True)
    (out/'STAGE76_AUDIT.json').write_text(canonical(report),encoding='utf-8')
    with (out/'STAGE76_SELECTED_ROLE_AUDIT.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['source_id','path','line','function','uid','type','test_source','qualification','native_semantics_verified','exchange_boundary_verified','authorization_policy_verified','rationale'])
        w.writeheader()
        for r in rows:
            w.writerow({k:r[k] for k in w.fieldnames})
    (out/'STAGE76_CLAIM_BOUNDARY.md').write_text(
        '# Stage 76 evidence boundary\n\n'
        'The predeclared Stage 75 selection reproduces, but its role labels are not semantic ground truth.\n\n'
        f"- Selected role records: {len(rows)}; distinct functions: {report['selected_unique_functions']}.\n"
        f"- Selected role records in test files: {report['selected_test_role_records']}.\n"
        f"- Direct local syntactic edges among selected functions: {report['selected_to_selected_direct_local_call_edges']}.\n"
        '- No native real-application operation triplet or exchange adapter has been validated.\n'
        '- The appropriate next validation is pinned-source semantic adjudication, followed by native tests.\n',encoding='utf-8')
    manifest={p.name:sha256(p.read_bytes()) for p in sorted(out.glob('STAGE76_*')) if p.is_file()}
    (out/'SHA256_MANIFEST.json').write_text(canonical(manifest),encoding='utf-8')


def main(argv=None):
    p=argparse.ArgumentParser()
    p.add_argument('--evidence',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    args=p.parse_args(argv)
    data=load_inputs(args.evidence.read_bytes())
    report,rows=run(data)
    write_report(args.output,report,rows)
    print('STAGE76_FROZEN_SELECTION_REPLAY_PASS')
    print('SELECTED_ROLE_RECORDS',len(rows),'UNIQUE_FUNCTIONS',report['selected_unique_functions'],'TEST_ROLE_RECORDS',report['selected_test_role_records'])
    print('SELECTED_DIRECT_LOCAL_EDGES',report['selected_to_selected_direct_local_call_edges'])
    print('NATIVE_ADAPTERS',report['authorized_exchange_adapters_generated'],'NATIVE_TRACES',report['native_application_traces_executed'])
    print('STAGE76_VERDICT',report['verdict'])

if __name__=='__main__':
    main()
