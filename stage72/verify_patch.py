#!/usr/bin/env python3
"""Audit exact frozen source-to-patch lineage. Never load v4.2.2 at synthesis."""
import argparse, ast, hashlib, json, subprocess
from patch_custody import source_lineage
from pathlib import Path
SRC='netbox/dcim/api/serializers_/devices.py'
SRC_HASH='6b81aff037258296d589e0b541e8e1f6a60857b2079766a1bbe3c47e7726b4db'
PATCH_HASH='ffa37c8ad7efc40278d0149ed5f40388c2115427604cb29ee634d244886375cf'
COMMIT='9d82a668a4a8a2762d8f1f6a9754234a99888313'
BEFORE=['id','url','display_url','display','mac_address','assigned_object_type','assigned_object','description','comments']
AFTER=BEFORE[:6]+['assigned_object_id']+BEFORE[6:]
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(root,*args):
 p=subprocess.run(['git','-C',str(root),*args],capture_output=True,text=True)
 if p.returncode:raise RuntimeError('GIT_FAILED: '+p.stderr[:150])
 return p.stdout.strip()
def fields(txt):
 t=ast.parse(txt);cls=next(n for n in t.body if isinstance(n,ast.ClassDef) and n.name=='MACAddressSerializer')
 meta=next(n for n in cls.body if isinstance(n,ast.ClassDef) and n.name=='Meta')
 stmt=next(n for n in meta.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='fields' for x in n.targets))
 return list(ast.literal_eval(stmt.value))
def check(root,patch,after=False):
 root=Path(root);patch=Path(patch)
 if run(root,'rev-parse','HEAD')!=COMMIT:raise RuntimeError('WRONG_SOURCE_COMMIT')
 if sha(patch)!=PATCH_HASH:raise RuntimeError('FROZEN_PATCH_HASH_MISMATCH')
 txt=(root/SRC).read_text(encoding='utf8')
 ff=fields(txt)
 if after:
  if ff!=AFTER:raise RuntimeError('UNEXPECTED_FIELDS_AFTER_PATCH')
  if run(root,'diff','--name-only')!=SRC:raise RuntimeError('PATCH_MODIFIED_EXTRA_SOURCE')
  out=run(root,'diff','--numstat').split()
  if out[:2]!=['1','1']:raise RuntimeError('PATCH_NOT_SINGLE_REPLACED_LINE')
 else:
  source_lineage(root/SRC)  # Exact bytes or LF/CRLF-equivalent to frozen Windows source
  if ff!=BEFORE:raise RuntimeError('UNEXPECTED_FIELDS_BEFORE_PATCH')
  if run(root,'status','--porcelain'):raise RuntimeError('SOURCE_DIRTY')
 return {'source_commit':COMMIT,'serializer_sha256':sha(root/SRC),'patch_sha256':sha(patch),'field_count':len(ff),'fields':ff,'phase':('after' if after else 'before'),'untouched_heldout_source':True}
def main():
 p=argparse.ArgumentParser();p.add_argument('mode',choices=['check-before','check-after','selftest']);p.add_argument('--source-root');p.add_argument('--patch');p.add_argument('--output');a=p.parse_args()
 if a.mode=='selftest':
  assert AFTER==BEFORE[:6]+['assigned_object_id']+BEFORE[6:]
  assert len(AFTER)==len(BEFORE)+1
  assert 'assigned_object_id' not in BEFORE
  print('STAGE72_VERIFIER_SELFTEST_PASS');return
 report=check(a.source_root,a.patch,a.mode=='check-after')
 Path(a.output).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print('STAGE72_FROZEN_SOURCE_'+report['phase'].upper()+'_PASS')
if __name__=='__main__':main()
