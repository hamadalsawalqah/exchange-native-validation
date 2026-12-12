#!/usr/bin/env python3
"""Summarize actual native API contrasts without asserting success on missing data."""
import argparse, json, pathlib, sys
p=argparse.ArgumentParser()
p.add_argument('--v420',required=True);p.add_argument('--v422',required=True);p.add_argument('--output',required=True)
a=p.parse_args()
try:
 x=json.loads(pathlib.Path(a.v420).read_text(encoding='utf8'))
 y=json.loads(pathlib.Path(a.v422).read_text(encoding='utf8'))
 assert x['version_requested']=='4.2.0' and y['version_requested']=='4.2.2'
 expected={'v420_denied_assignment_400': (x.get('authorized_positive') or {}).get('status')==400,
  'v422_allows_assignment_201': (y.get('authorized_positive') or {}).get('status')==201,
  'v422_assignment_persists': (y.get('authorized_positive') or {}).get('assignment_matches_fixture') is True,
  'v420_restricted_denied': (x.get('restricted_negative') or {}).get('denied') is True,
  'v422_restricted_denied': (y.get('restricted_negative') or {}).get('denied') is True,
  'v420_anonymous_denied': (x.get('unauthenticated_negative') or {}).get('denied') is True,
  'v422_anonymous_denied': (y.get('unauthenticated_negative') or {}).get('denied') is True,
  'v420_plain_control': (x.get('assertions') or {}).get('admin_plain_created') is True,
  'v422_plain_control': (y.get('assertions') or {}).get('admin_plain_created') is True,
  'v420_cleaned': x.get('fixture_cleanup_pass') is True,
  'v422_cleaned': y.get('fixture_cleanup_pass') is True,
  'v420_native_measured': x.get('verdict')=='NATIVE_CONTRAST_MEASURED',
  'v422_native_measured': y.get('verdict')=='NATIVE_CONTRAST_MEASURED'}
 result={'stage':69,'schema':'EXCHANGE_STAGE69_COMPARISON_1',
   'mode':'AUTHENTIC_ISOLATED_NATIVE_API_COMPARISON',
   'metrics':expected,'observations':{'v420':x.get('authorized_positive'), 'v422':y.get('authorized_positive')},
   'verdict':'NATIVE_HISTORICAL_CONTRAST_CONFIRMED' if all(expected.values()) else 'NATIVE_HOLD_OR_CONTRADICTED',
   'scientific_limitations':['Historical issue already known; not prospective discovery',
     'Negative tests establish only tested principal/operation/fixture',
     'Compiler synthesis and authorization preservation across continuations not demonstrated',
     'Unresolved 53 candidates remain unlabeled',
     'No strong baseline comparison or prospective evaluation yet']}
 out=pathlib.Path(a.output); out.parent.mkdir(parents=True,exist_ok=True)
 out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf8')
 print('STAGE69_COMPARISON',result['verdict'])
 for k,v in expected.items(): print('CHECK',k,v)
 print('RESULT_JSON',out)
 sys.exit(0 if all(expected.values()) else 2)
except Exception as e:
 print('STAGE69_COMPARE_HOLD',type(e).__name__,str(e),file=sys.stderr); sys.exit(2)
