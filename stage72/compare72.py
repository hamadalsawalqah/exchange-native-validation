#!/usr/bin/env python3
"""Strict native three-arm experiment; refusal when any control is missing."""
import argparse,json,sys
from pathlib import Path

def assess(original,patched,fixed,patchcheck):
 arms={'original':original,'patched':patched,'fixed':fixed}
 statuses={k:(v.get('authorized_positive') or {}).get('status') for k,v in arms.items()}
 checks={
  'frozen_patch_applied':patchcheck.get('phase')=='after' and patchcheck.get('field_count')==10,
  'original_version':original.get('observed_version','').startswith('4.2.0'),
  'patched_original_version':patched.get('observed_version','').startswith('4.2.0'),
  'fixed_version':fixed.get('observed_version','').startswith('4.2.2'),
  'original_rejects_assigned_create':statuses['original']==400,
  'patched_accepts_assigned_create':statuses['patched']==201,
  'fixed_accepts_assigned_create':statuses['fixed']==201,
 }
 for arm,v in arms.items():
  checks[arm+'_native_complete']=v.get('verdict')=='NATIVE_CONTRAST_MEASURED'
  checks[arm+'_cleanup_pass']=v.get('fixture_cleanup_pass') is True
  checks[arm+'_plain_write_control']=v.get('assertions',{}).get('admin_plain_created') is True
  checks[arm+'_restricted_denied']=v.get('restricted_negative',{}).get('denied') is True
  checks[arm+'_anonymous_denied']=v.get('unauthenticated_negative',{}).get('denied') is True
 for arm in ('patched','fixed'):
  v=arms[arm]['authorized_positive']
  checks[arm+'_readback']=v.get('readback_status')==200 and v.get('assignment_matches_fixture') is True
 return {'schema':'EXCHANGE_STAGE72_NATIVE_SYNTHESIZED_PATCH_1',
  'checks':checks,'statuses':statuses,'verdict':('PATCH_NATIVE_CAUSAL_CONTRAST_CONFIRMED' if all(checks.values()) else 'HOLD_OR_CONTRADICTION'),
  'limitations':['Same simple structural-pair baseline proposes identical patch',
   'One previously identified historical case; not independent generalization',
   'Tested authorization only for the given principal/actions/fixtures',
   'Patch modifies application source, not a general continuation-aware exchange adapter',
   'Neither information-flow noninterference nor unbounded continuation preservation proven']}

def main():
 p=argparse.ArgumentParser()
 for n in ['original','patched','fixed','patch-check','output']:p.add_argument('--'+n,required=True)
 a=p.parse_args();load=lambda f:json.loads(Path(f).read_text(encoding='utf8'))
 r=assess(load(a.original),load(a.patched),load(a.fixed),load(a.patch_check))
 Path(a.output).write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
 print('STAGE72_NATIVE_VERDICT',r['verdict'])
 for k,v in sorted(r['checks'].items()):print('CHECK',k,v)
 return 0 if r['verdict']=='PATCH_NATIVE_CAUSAL_CONTRAST_CONFIRMED' else 2
if __name__=='__main__':sys.exit(main())
