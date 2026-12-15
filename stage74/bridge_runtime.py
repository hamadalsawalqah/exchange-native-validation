"""Small runtime for the investigator-defined Stage74 operation grammar."""
class CompiledBridge:
    def __init__(self,client,role,initial_view,plan):
        self.client=client;self.role=role;self.view=dict(initial_view)
        self.plan=plan;self.source_calls=0
    def status_view(self):return dict(self.view)
    def operate(self,op):
        method='status' if op=='status' else 'reserve' if op.startswith('reserve') else 'quota'
        mode=self.plan[method]
        if mode=='DENY':return {'status':403,'body':{'detail':'reserve forbidden' if method=='reserve' else 'quota forbidden'}}
        if mode=='LOCAL':
            assert method=='status'
            return {'status':200,'body':dict(self.view)}
        assert mode=='SOURCE_RPC'
        self.source_calls+=1
        if method=='reserve':
            response=self.client.post('/reserve',json={'units':int(op[-1])},headers={'X-Role':self.role})
        else:response=self.client.get('/quota',headers={'X-Role':self.role})
        result={'status':response.status_code,'body':response.json()}
        if method=='reserve' and response.status_code==200:
            self.view['reserved']=response.json()['reserved']
        return result
