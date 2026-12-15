"""Native in-process Starlette HTTP regression for duplicate Cookie and Set-Cookie.

The ASGI transport boundary is investigator-defined. The application and middleware
are native Starlette; the endpoint is a disclosed experiment harness, not a
third-party production application. All headers traverse a trusted channel.
"""
from __future__ import annotations
import json
from pathlib import Path
from adapter_runtime import encode, decode

ROOT = Path(__file__).resolve().parent

class ExchangeBoundary:
    def __init__(self, app, kind, generated=None):
        self.app=app
        self.kind=kind
        self.generated=generated
        self.transactions=[]
    def roundtrip(self, headers, direction):
        raw=[(k.decode('latin-1'),v.decode('latin-1')) for k,v in headers]
        allowed=[k.lower() for k,v in raw]  # trusted internal all-header transport
        t=self.generated.trusted_internal_encode(raw) if self.generated is not None else encode(raw,self.kind,allowed)
        recovered=decode(json.loads(json.dumps(t)))
        self.transactions.append({'direction':direction,'input_count':len(raw),'output_count':len(recovered),
                                  'input_set_cookie':sum(k.lower()=='set-cookie' for k,v in raw),
                                  'output_set_cookie':sum(k.lower()=='set-cookie' for k,v in recovered),
                                  'input_cookie':sum(k.lower()=='cookie' for k,v in raw),
                                  'output_cookie':sum(k.lower()=='cookie' for k,v in recovered)})
        return [(k.encode('latin-1'),v.encode('latin-1')) for k,v in recovered]
    async def __call__(self, scope, receive, send):
        if scope['type']!='http':return await self.app(scope,receive,send)
        new_scope=dict(scope)
        new_scope['headers']=self.roundtrip(scope['headers'],'request')
        async def send_wrapped(message):
            if message['type']=='http.response.start':
                message=dict(message)
                message['headers']=self.roundtrip(message['headers'],'response')
            await send(message)
        return await self.app(new_scope,receive,send_wrapped)

def run_trial(kind):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route
    from starlette.middleware.sessions import SessionMiddleware
    from starlette.testclient import TestClient

    async def handler(request:Request):
        count=request.session.get('count',0)+1
        request.session['count']=count
        response=JSONResponse({'count':count,'cookie_pairs':request.headers.getlist('cookie'),
                               'cookie_names':sorted(request.cookies.keys())})
        response.set_cookie('app-marker','witness')
        return response
    app=Starlette(routes=[Route('/cycle',handler)])
    app.add_middleware(SessionMiddleware,secret_key='exchange-stage73-fixed-secret')
    generated=None
    if kind=='inferred':
        import importlib.util
        compiled=json.loads((ROOT/'outputs'/'BOUNDED_RESULTS.json').read_text())
        case=next(x for x in compiled if x['case']=='C0_inferred_cookie_sites')
        path=ROOT/case['adapter_artifact']['path']
        spec=importlib.util.spec_from_file_location('exchange73_generated_asgi',path)
        generated=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generated)
    wrapped=ExchangeBoundary(app,kind if kind!='inferred' else generated.ADAPTER_KIND,generated=generated) if kind!='native' else app
    with TestClient(wrapped) as client:
        # Force two independently emitted Cookie header fields. A conventional
        # single-value map cannot preserve Request.cookies.getlist('cookie').
        first=client.get('/cycle',headers=[('cookie','a=1'),('cookie','b=2')])
        second=client.get('/cycle')
        output={
          'version':'starlette-0.50.0',
          'representation':kind,
          'first_status':first.status_code,
          'second_status':second.status_code,
          'first_count':first.json()['count'],
          'second_count':second.json()['count'],
          'first_cookie_pairs':first.json()['cookie_pairs'],
          'first_cookie_names':first.json()['cookie_names'],
          'first_set_cookie_count':len(first.headers.get_list('set-cookie')),
          'second_set_cookie_count':len(second.headers.get_list('set-cookie')),
          'exchange_boundaries':(wrapped.transactions if kind!='native' else []),
        }
    return output

def experiment():
    # The selected representation is read from compiler output, not manually
    # decided by the HTTP experiment.
    comp=json.loads((ROOT/'outputs'/'BOUNDED_RESULTS.json').read_text())
    inferred=next(c for c in comp if c['case']=='C0_inferred_cookie_sites')
    if inferred['status']!='COMPILED':
        raise AssertionError('NO_SOURCE_DERIVED_ADAPTER')
    selected=inferred['adapter']
    results={kind:run_trial(kind) for kind in ('native','first','grouped','ordered')}
    results['inferred']=run_trial('inferred')
    target=results['native']
    checks={}
    for kind in ('first','grouped','ordered','inferred'):
        cand=results[kind]
        checks[kind]={field:(cand[field]==target[field]) for field in (
            'first_status','second_status','first_count','second_count',
            'first_cookie_pairs','first_cookie_names','first_set_cookie_count','second_set_cookie_count')}
    result={'protocol':'STAGE73_NATIVE_STARLETTE_ASGI_CONTINUATION','generated_adapter_imported':True,'inferred_adapter':selected,'source_site_count':len(inferred['source_sites']),'results':results,'comparison':checks}
    (ROOT/'outputs'/'ASGI_NATIVE.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print('STAGE73_ASGI_RESULTS',[(k,r['first_count'],r['second_count'],r['first_set_cookie_count'],r['first_cookie_pairs']) for k,r in results.items()])
    print('STAGE73_ASGI_COMPARISON', {k:sum(v.values()) for k,v in checks.items()})
    if not all(checks['inferred'].values()) or not all(checks['grouped'].values()) or not all(checks['ordered'].values()):
        raise AssertionError('GROUPED_OR_ORDERED_DID_NOT_PRESERVE_NATIVE')
    if all(checks['first'].values()):
        raise AssertionError('LOSSY_BASELINE_SHOULD_FAIL')
    summary_path=ROOT/'outputs'/'SUMMARY.json'
    summary=json.loads(summary_path.read_text())
    summary['native_asgi']='PASS'
    summary['asgi_checks']={k:sum(v.values()) for k,v in checks.items()}
    summary['native_asgi_generated_adapter_executed']=True
    summary_path.write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    return result
if __name__=='__main__':experiment()
