import pathlib,unittest,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import stage76_audit as a
import verify_pinned_source as source_audit
import ast

class Tests(unittest.TestCase):
    def test_fixture_classification(self):
        self.assertTrue(a.is_test_path('src/tests/api/test_cart.py'))
        self.assertFalse(a.is_test_path('src/pretix/api/auth/permission.py'))
        self.assertEqual(a.signal_evidence({'path':'src/stock/api.py','type':'authorization','signals':['get_queryset']})[0], 'GENERIC_QUERYSET_SIGNAL')
        self.assertEqual(a.signal_evidence({'path':'src/stock/api.py','type':'authorization','signals':['has_permission']})[0], 'PERMISSION_NAMED_SIGNAL')
    def test_syntactic_local_edge_only(self):
        def item(n,fn,calls):
            return {'source_id':'X','file':'same.py','function':fn,'uid':str(n),'calls':calls}
        a1=item(1,'Foo.m',['self.n','obj.z','get'])
        a2=item(2,'Foo.n',[])
        a3=item(3,'Foo.z',[])
        e=a.static_edges([a1,a2,a3],[{'source_id':'X','uid':'1'},{'source_id':'X','uid':'2'}])
        self.assertEqual([(x['to_function'],x['both_in_frozen_selection']) for x in e],[('Foo.n',True)])
    def test_frozen_replay(self):
        root=pathlib.Path(__file__).resolve().parent
        d=a.load_inputs((root/'STAGE75_FROZEN_EVIDENCE.zip').read_bytes())
        self.assertTrue(a.verify_selection(d))
        r,rows=a.run(d)
        self.assertEqual(len(rows),18)
        self.assertEqual(r['selected_unique_functions'],15)
        self.assertEqual(r['authorized_exchange_adapters_generated'],0)
        self.assertEqual(r['native_application_traces_executed'],0)
    def test_nested_function_source_locator(self):
        src='class TestCase:\n    def test_it(self):\n        def nested():\n            return 1\n        return nested()\n'
        t=ast.parse(src)
        self.assertEqual(source_audit.locate_function(t,'nested',3)[0], 'TestCase.test_it.nested')
        self.assertEqual(source_audit.locate_function(t,'TestCase.test_it',2)[0], 'TestCase.test_it')
        with self.assertRaises(ValueError):source_audit.locate_function(t,'nested',2)
    def test_integrity_failure(self):
        root=pathlib.Path(__file__).resolve().parent
        d=a.load_inputs((root/'STAGE75_FROZEN_EVIDENCE.zip').read_bytes())
        d['selected'][0]['uid']='wrong'
        with self.assertRaises(ValueError):a.verify_selection(d)

if __name__=='__main__':unittest.main()
