import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from native_app import create_app
from stage74 import source_dependencies, plan_for, no_offline_witness

class Tests(unittest.TestCase):
    def test_source_extracts_hidden_field(self):
        x=source_dependencies()['method_dependencies']
        self.assertIn('quota',x['reserve']['fields'])
        self.assertNotIn('quota',x['status']['fields'])
    def test_approved_operation_remains_remote(self):
        p=plan_for('member',source_dependencies())
        self.assertEqual('SOURCE_RPC',p['reserve'])
        self.assertEqual('LOCAL',p['status'])
        self.assertEqual('DENY',p['quota'])
    def test_native_source_role_policy(self):
        app,ledger=create_app(2)
        with TestClient(app) as c:
            self.assertEqual(403,c.get('/quota',headers={'X-Role':'member'}).status_code)
            self.assertEqual(403,c.post('/reserve',json={'units':1},headers={'X-Role':'guest'}).status_code)
            self.assertEqual(200,c.post('/reserve',json={'units':1},headers={'X-Role':'member'}).status_code)
            self.assertEqual(1,ledger.reserved)
    def test_offline_distinguishing_witness(self):
        w=no_offline_witness()
        self.assertEqual(w['projection'],{'reserved':0,'label':'open'})
        self.assertNotEqual(w['native_a'],w['native_b'])
    def test_policy_not_claimed_inferred(self):
        self.assertEqual('investigator supplied',source_dependencies()['policy_source'])
if __name__=='__main__':unittest.main()
