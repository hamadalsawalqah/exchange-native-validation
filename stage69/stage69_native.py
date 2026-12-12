#!/usr/bin/env python3
"""Isolated native NetBox v4.2.0/v4.2.2 validation. No production targets."""
import argparse, datetime, hashlib, json, os, re, secrets, sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def request(base, path, token=None, method='GET', body=None):
    headers = {'Accept':'application/json'}
    if token: headers['Authorization'] = 'Token ' + token
    data = None if body is None else json.dumps(body).encode('utf8')
    if data is not None: headers['Content-Type'] = 'application/json'
    req = Request(base + path, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=30) as resp:
            return {'status':resp.status, 'body':read_json(resp.read(200000))}
    except HTTPError as e:
        return {'status':e.code, 'body':read_json(e.read(200000))}


def read_json(raw):
    try: return json.loads(raw.decode('utf8'))
    except Exception: return {'non_json':raw[:400].decode('utf8','replace')}


def check(cond, why):
    if not cond: raise RuntimeError(why)


def create(base, path, token, obj):
    return request(base, path, token, method='POST', body=obj)


def remove(base,path,token,idx):
    return request(base, f'{path}{idx}/', token, method='DELETE')


def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def main_run(a):
    # Only the caller's freshly launched local isolated container is accepted.
    check(re.fullmatch(r'http://127\.0\.0\.1:[0-9]{4,5}',a.base_url) is not None, 'LOCAL_ONLY_URL_REQUIRED')
    check(a.version in ('4.2.0','4.2.2'),'UNSUPPORTED_VERSION')
    admin=os.environ.get('EX69_ADMIN_TOKEN','')
    limited=os.environ.get('EX69_LIMITED_TOKEN','')
    check(len(admin)==40 and len(limited)==40 and admin!=limited,'TWO_DISTINCT_TOKENS_REQUIRED')
    out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True)
    report={'schema':'EXCHANGE_STAGE69_NATIVE_1','version_requested':a.version,
      'when_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
      'scope':'isolated_local_docker_only', 'native_api_attempted':False,
      'authorized_positive':None, 'restricted_negative':None, 'unauthenticated_negative':None,
      'fixture_cleanup_pass':False,'observed_version':None,
      'events':[], 'errors':[], 'assertions':{}}
    mac_base='/api/dcim/mac-addresses/'
    created=[]
    try:
        status=request(a.base_url,'/api/status/',admin)
        report['status_code']=status['status']
        check(status['status']==200, 'API_STATUS_NOT_200')
        observed=str(status['body'].get('netbox-version',''))
        report['observed_version']=observed
        check(observed.startswith(a.version),'VERSION_MISMATCH_'+observed)
        nonce=secrets.token_hex(4)
        site_path='/api/dcim/sites/'
        vm_path='/api/virtualization/virtual-machines/'
        vmi_path='/api/virtualization/interfaces/'
        site=create(a.base_url,site_path,admin,{'name':'Exchange 69 '+nonce,'slug':'ex69-'+nonce})
        report['events'].append({'step':'site','status':site['status']})
        check(site['status']==201,'FIXTURE_SITE_'+str(site['body']))
        created.append((site_path,site['body']['id']))
        vm=create(a.base_url,vm_path,admin,{'name':'ex69-vm-'+nonce,'site':site['body']['id'],'status':'active'})
        report['events'].append({'step':'vm','status':vm['status']})
        check(vm['status']==201,'FIXTURE_VM_'+str(vm['body']))
        created.append((vm_path,vm['body']['id']))
        vmi=create(a.base_url,vmi_path,admin,{'name':'ex69-eth0','virtual_machine':vm['body']['id']})
        report['events'].append({'step':'vmi','status':vmi['status']})
        check(vmi['status']==201,'FIXTURE_VMI_'+str(vmi['body']))
        created.append((vmi_path,vmi['body']['id']))
        iface_id=vmi['body']['id']
        suffix=secrets.token_hex(5)
        mac='02:'+':'.join(suffix[i:i+2] for i in (0,2,4,6,8))
        # Plain create serves as an API-execution positive control (without assignment).
        plain=create(a.base_url,mac_base,admin,{'mac_address':mac})
        report['native_api_attempted']=True
        report['events'].append({'step':'admin_plain_create_control','status':plain['status'],'response':plain['body']})
        report['assertions']['admin_plain_created']=plain['status']==201
        if plain['status']==201 and isinstance(plain['body'],dict) and 'id' in plain['body']:
            created.append((mac_base,plain['body']['id']))
        # Distinct MAC addresses prevent conflicts among outcomes.
        def mk_mac():
            h=secrets.token_hex(5)
            return '02:'+':'.join(h[i:i+2] for i in (0,2,4,6,8))
        payload={'mac_address':mk_mac(),'assigned_object_type':'virtualization.vminterface','assigned_object_id':iface_id}
        # Restricted principal with no object permissions.
        restricted=create(a.base_url,mac_base,limited,payload)
        report['events'].append({'step':'restricted_write','status':restricted['status'],'response':restricted['body']})
        report['restricted_negative']={'status':restricted['status'],'denied':restricted['status'] in (401,403)}
        if restricted['status'] in (200,201) and isinstance(restricted['body'],dict):
            if restricted['body'].get('id') is not None: created.append((mac_base,restricted['body']['id']))
        # Anonymous request must also deny writes.
        anonymous=create(a.base_url,mac_base,None,{'mac_address':mk_mac(),
         'assigned_object_type':'virtualization.vminterface','assigned_object_id':iface_id})
        report['events'].append({'step':'anonymous_write','status':anonymous['status'],'response':anonymous['body']})
        report['unauthenticated_negative']={'status':anonymous['status'],'denied':anonymous['status'] in (401,403)}
        if anonymous['status'] in (200,201) and isinstance(anonymous['body'],dict):
            if anonymous['body'].get('id') is not None: created.append((mac_base,anonymous['body']['id']))
        # Exact historical behavior measurement, no forced target outcome.
        assigned=create(a.base_url,mac_base,admin,{'mac_address':mk_mac(),
         'assigned_object_type':'virtualization.vminterface','assigned_object_id':iface_id})
        report['events'].append({'step':'authorized_assigned_create','status':assigned['status'],'response':assigned['body']})
        report['authorized_positive']={'status':assigned['status']}
        if assigned['status']==201 and isinstance(assigned['body'],dict):
            idx=assigned['body'].get('id')
            report['authorized_positive']['created_id']=idx
            report['authorized_positive']['response_assigned_id']=assigned['body'].get('assigned_object_id')
            if idx is not None:
                created.append((mac_base,idx))
                got=request(a.base_url,mac_base+str(idx)+'/',admin)
                report['authorized_positive']['readback_status']=got['status']
                if isinstance(got['body'],dict):
                    report['authorized_positive']['readback_assigned_id']=got['body'].get('assigned_object_id')
                    report['authorized_positive']['assignment_matches_fixture']=got['body'].get('assigned_object_id')==iface_id
        report['assertions']['restricted_denied']=report['restricted_negative']['denied']
        report['assertions']['anonymous_denied']=report['unauthenticated_negative']['denied']
        report['assertions']['historical_expected_behavior']=(assigned['status']==400 if a.version=='4.2.0' else 
          assigned['status']==201 and report['authorized_positive'].get('assignment_matches_fixture') is True)
    except Exception as ex:
        report['errors'].append({'type':type(ex).__name__,'message':str(ex)[:1000]})
    finally:
        cleanup=[]
        for path,idx in reversed(created):
            try:
                res=remove(a.base_url,path,admin,idx)
                cleanup.append({'resource':path,'status':res['status'],'removed':res['status'] in (200,202,204)})
            except Exception as ex:
                cleanup.append({'resource':path,'error':type(ex).__name__,'removed':False})
        report['cleanup']=cleanup
        report['fixture_cleanup_pass']=all(x.get('removed',False) for x in cleanup) and len(cleanup)>0
        report['verdict']='NATIVE_CONTRAST_MEASURED' if (report['native_api_attempted'] and
            report['fixture_cleanup_pass'] and not report['errors'] and
            report['assertions'].get('restricted_denied') and report['assertions'].get('anonymous_denied') and
            report['assertions'].get('admin_plain_created')) else 'NATIVE_HOLD'
        out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n',encoding='utf8')
        print('STAGE69_REPORT',out)
        print('STAGE69_VERDICT',report['verdict'])
        print('STAGE69_VERSION',report['observed_version'])
        print('STAGE69_ASSIGNED_CREATE_STATUS',(report.get('authorized_positive') or {}).get('status'))
        print('STAGE69_UNAUTH_DENIED',(report.get('unauthenticated_negative') or {}).get('denied'))
        print('STAGE69_RESTRICTED_DENIED',(report.get('restricted_negative') or {}).get('denied'))
        print('STAGE69_FIXTURE_CLEANED',report['fixture_cleanup_pass'])
        if report['verdict']!='NATIVE_CONTRAST_MEASURED': return 2
    return 0

def selftest(_):
    assert digest({'b':2,'a':1})==digest({'a':1,'b':2})
    assert read_json(b'{"a": 1}')=={'a':1}
    assert re.fullmatch(r'http://127\.0\.0\.1:[0-9]{4,5}', 'http://127.0.0.1:18420')
    print('STAGE69_SELFTEST_PASS')
    return 0

def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest='cmd',required=True)
    x=sub.add_parser('native');x.add_argument('--base-url',required=True);x.add_argument('--version',required=True)
    x.add_argument('--output',required=True)
    sub.add_parser('selftest')
    a=p.parse_args()
    try: return (selftest(a) if a.cmd=='selftest' else main_run(a))
    except Exception as e:
        print('STAGE69_HOLD',type(e).__name__,str(e),file=sys.stderr); return 2

if __name__=='__main__':sys.exit(main())
