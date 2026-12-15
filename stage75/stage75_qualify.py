"""Prespecified static qualification on authentic, independently developed source trees.

Do not interpret lexical/AST signals as security or adapter correctness.
"""
from __future__ import annotations
import argparse,ast,hashlib,json,pathlib,subprocess,sys,collections
HERE=pathlib.Path(__file__).resolve().parent
POLICY={'has_perm','has_perms','has_permission','has_object_permission',
 'check_permission','check_permissions','check_object_permissions','permission_required',
 'get_objects_for_user','get_objects_for_group','get_perms','get_user_perms',
 'get_group_perms','assign_perm','remove_perm','get_permissions','get_queryset',
 'filter_queryset','has_view_permission','has_change_permission','has_delete_permission'}
MUTATE={'save','delete','create','update','bulk_update','bulk_create','perform_create',
 'perform_update','perform_destroy','set','add','remove','clear','assign_perm',
 'remove_perm','transaction','atomic','post','put','patch','destroy'}
CONSUME={'serialize','to_representation','get_serializer','get_serializer_class',
 'get_queryset','filter_queryset','get','retrieve','list','test','assertEqual',
 'assertNotEqual','assertTrue','assertFalse','assertRaises','assertContains','assertIn'}
EXCLUDE={'.git','.venv','venv','node_modules','build','dist','migrations','__pycache__'}
def sha(data:bytes)->str:return hashlib.sha256(data).hexdigest()
def fqcall(n):
 if isinstance(n,ast.Name):return n.id
 if isinstance(n,ast.Attribute):return fqcall(n.value)+'.'+n.attr
 return ''
def enumerate_methods(node, stack=()):
 for child in getattr(node,'body',[]):
  if isinstance(child,(ast.FunctionDef,ast.AsyncFunctionDef)):
   yield child, '.'.join((*stack,child.name))
   yield from enumerate_methods(child,(*stack,child.name))
  elif isinstance(child,ast.ClassDef):
   yield from enumerate_methods(child,(*stack,child.name))
def features(node):
 calls=sorted({fqcall(n.func) for n in ast.walk(node) if isinstance(n,ast.Call)})
 lower={x.split('.')[-1] for x in calls}
 def hits(keys):return sorted(keys.intersection(lower))
 auth=hits(POLICY);mutation=hits(MUTATE);consumer=hits(CONSUME)
 # Structurally defined hooks are eligible even if their implementation delegates.
 if node.name in {'has_permission','has_object_permission','check_object_permissions','get_objects_for_user','get_objects_for_group'}:
  auth=sorted(set(auth+[node.name]))
 if node.name in {'perform_create','perform_update','perform_destroy','create','update','destroy'}:
  mutation=sorted(set(mutation+[node.name]))
 if node.name in {'to_representation','retrieve','list','get_queryset'}:
  consumer=sorted(set(consumer+[node.name]))
 return calls,auth,mutation,consumer
def git(*cmd):
 p=subprocess.run(['git',*cmd],capture_output=True,text=True)
 if p.returncode:raise RuntimeError(f'GIT_ERROR {cmd}: {p.stderr.strip()}')
 return p.stdout.strip()
def qualify(protocol,source_root):
 reports={};selected=[];inventory=[]
 for s in protocol['sources']:
  sid=s['id'];folder=source_root/sid
  if not folder.is_dir():raise RuntimeError(f'HOLD_SOURCE_MISSING {folder}')
  commit=git('-C',str(folder),'rev-parse','HEAD')
  if len(commit)!=40:raise RuntimeError('HOLD_BAD_COMMIT')
  dirty=git('-C',str(folder),'status','--porcelain')
  if dirty:raise RuntimeError(f'HOLD_DIRTY_SOURCE {sid}')
  files=[];records=[];parse_errors=[];material=[]
  for p in sorted(folder.rglob('*.py')):
   rel=p.relative_to(folder)
   if any(c in EXCLUDE for c in rel.parts):continue
   data=p.read_bytes();material.append(str(rel).encode()+b'\0'+bytes.fromhex(sha(data)))
   files.append({'path':rel.as_posix(),'sha256':sha(data)})
   try:tree=ast.parse(data,filename=rel.as_posix())
   except (SyntaxError,UnicodeError,ValueError) as e:
    parse_errors.append({'path':rel.as_posix(),'reason':type(e).__name__});continue
   for method,name in enumerate_methods(tree):
    calls,auth,mutation,consumer=features(method)
    eligible={'authorization':auth,'mutation':mutation,'consumer':consumer}
    if not any(eligible.values()):continue
    uid=sha((sid+'\t'+rel.as_posix()+'\t'+name).encode())
    records.append({'uid':uid,'file':rel.as_posix(),'function':name,
      'line':method.lineno,'calls':calls,'signals':eligible})
  if not files:raise RuntimeError(f'HOLD_NO_PYTHON_SOURCE {sid}')
  report={'source_id':sid,'repository':s['repository'],'commit':commit,
   'file_count':len(files),'parsed_file_count':len(files)-len(parse_errors),
   'parse_errors':parse_errors,'source_fingerprint':sha(b''.join(material)),
   'eligible_function_count':len(records),'candidate_signals':{
     typ:sum(bool(r['signals'][typ]) for r in records) for typ in protocol['selection']['types']}}
  reports[sid]=report
  inventory.extend([dict(source_id=sid,**r) for r in records])
  for typ in protocol['selection']['types']:
   candidates=sorted((r for r in records if r['signals'][typ]),key=lambda r:r['uid'])
   k=protocol['selection']['per_repo_per_type']
   for r in candidates[:k]:
    selected.append({'source_id':sid,'type':typ,'uid':r['uid'],
     'path':r['file'],'function':r['function'],'line':r['line'],
     'signals':r['signals'][typ]})
   report.setdefault('selection_counts',{})[typ]=min(k,len(candidates))
   if not candidates:report.setdefault('empty_strata',[]).append(typ)
 return {'reports':reports,'selected':selected,'inventory':inventory}
def execute(source_root,output):
 protocol=json.loads((HERE/'PREDECLARED_CORPUS.json').read_text())
 raw=(HERE/'PREDECLARED_CORPUS.json').read_bytes()
 r=qualify(protocol,source_root)
 output.mkdir(parents=True,exist_ok=True)
 outcome={'protocol':protocol['protocol'],'predeclared_sha256':sha(raw),
  'source_reports':r['reports'],'selected_count':len(r['selected']),
  'candidate_rows':len(r['inventory']),
  'verdict':'EXTERNAL_SOURCE_QUALIFIED_NOT_NATIVE_AND_NOT_COMPILER_VALIDATION',
  'limitations':['Static source hints only; no call graph or runtime consumer semantics',
    'No deployed application or end-to-end exchange transformation executed',
    'Selected inputs are two independent application repositories, but functions are unverified AST signals and no applications are run',
    'Selection is deterministic but investigator-chosen repositories are not statistically representative',
    'No superiority claim and no first-party policies automatically inferred']}
 def dump(name,obj):(output/name).write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
 dump('STAGE75_QUALIFICATION.json',outcome)
 dump('STAGE75_SELECTED.json',r['selected'])
 dump('STAGE75_STATIC_INVENTORY.json',r['inventory'])
 print('STAGE75_SOURCE_QUALIFICATION_PASS')
 for k,v in r['reports'].items():print('SOURCE',k,v['commit'],v['file_count'],v['candidate_signals'],v.get('empty_strata',[]))
 print('STAGE75_SELECTED',len(r['selected']))
 print('STAGE75_VERDICT',outcome['verdict'])
 return outcome
if __name__=='__main__':
 parser=argparse.ArgumentParser()
 parser.add_argument('--source-root',type=pathlib.Path,required=True)
 parser.add_argument('--output',type=pathlib.Path,required=True)
 args=parser.parse_args();execute(args.source_root,args.output)
