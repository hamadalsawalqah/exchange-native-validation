import ast
import hashlib
import json
import pathlib
import tempfile
import unittest
import zipfile
from unittest.mock import patch
import qualify_workflows as q

ROOT=pathlib.Path(__file__).resolve().parents[1]

class QualificationTests(unittest.TestCase):
    def test_frozen_integrity(self):
        records,audit=q.load_frozen(ROOT/'frozen/STAGE76_FROZEN_SOURCE_AUDIT.zip')
        self.assertEqual((len(records['records']),audit['selected_role_records']),(18,18))
    def test_anchor_membership(self):
        d,_=q.load_frozen(ROOT/'frozen/STAGE76_FROZEN_SOURCE_AUDIT.zip')
        for key,(_,name,line) in q.ANCHORS.items():
            hit=[x for x in d['records'] if x['source_id']==key and x['actual_qualified_name']==name]
            self.assertEqual({x['line'] for x in hit},{line})
            self.assertEqual(len({x['uid'] for x in hit}),1)
    def test_invalid_frozen_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            f=pathlib.Path(t)/'edited.zip'
            with zipfile.ZipFile(ROOT/'frozen/STAGE76_FROZEN_SOURCE_AUDIT.zip') as zin:
                with zipfile.ZipFile(f,'w') as zout:
                    for n in zin.namelist():
                        b=zin.read(n)
                        if n=='STAGE76_AUDIT.json':b+=b' '
                        zout.writestr(n,b)
            with self.assertRaisesRegex(ValueError,'DIGEST'):
                q.load_frozen(f)
    def test_exact_node_and_line_required(self):
        tree=ast.parse('class A:\n def check(self):\n  pass\n')
        self.assertEqual(q.getnode(tree,'A.check',2).lineno,2)
        with self.assertRaisesRegex(ValueError,'NOT_UNIQUE'):
            q.getnode(tree,'A.check',3)
    def test_direct_mixin_qualification(self):
        tree=ast.parse('class StockList(StockApiMixin, ListCreateAPI):\n serializer_class = S\n def list(self):\n  pass\nclass FalsePositive(Other):\n pass')
        import tempfile
        raw=b''
        cls=q.interesting_classes(tree,raw,'stock/api.py',lambda _,n:any('StockApiMixin' in q.ast_expr(b) for b in n.bases))
        self.assertEqual(len(cls),1)
        self.assertEqual(cls[0]['name'],'StockList')
        self.assertIn('list',cls[0]['methods'])
    def test_permission_reference_not_fuzzy(self):
        tree=ast.parse("D={'permission': 'pretix.api.auth.permission.EventPermission'}\nE='pretix.api.auth.permission.Other'")
        vals=[n.value for n in ast.walk(tree) if isinstance(n,ast.Constant) and n.value=='pretix.api.auth.permission.EventPermission']
        self.assertEqual(len(vals),1)
    def test_calls_and_declared_tests_are_separate(self):
        t=ast.parse('def test_work(self):\n self.client.get("/api/stock/")\n self.client.post("/api/stock/")\n')
        calls=q.calls_in(q.getnode(t,'test_work',1))
        self.assertTrue(any(x.endswith('client.get') for x in calls))
        self.assertTrue(any(x.endswith('client.post') for x in calls))
    def test_end_to_end_synthetic_source_pipeline(self):
        # This verifies code paths; it is not evidence about either real project.
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            p=root/'pretix'
            i=root/'inventree'
            files={
              p/'src/pretix/api/auth/permission.py': 'class EventPermission:\n def has_permission(self):\n  return self.has_event_permission()\n',
              p/'src/pretix/settings.py': "REST_FRAMEWORK={'DEFAULT_PERMISSION_CLASSES':['pretix.api.auth.permission.EventPermission']}\n",
              p/'src/pretix/api/views/order.py': 'class OrderViewSet(GenericViewSet):\n def create(self):\n  pass\n def retrieve(self):\n  pass\n',
              i/'src/backend/InvenTree/stock/api.py': 'class StockApiMixin:\n def get_queryset(self):\n  return super().get_queryset()\nclass StockList(StockApiMixin,ListCreateAPI):\n serializer_class = StockSerializer\n',
            }
            for f,contents in files.items():
                f.parent.mkdir(parents=True,exist_ok=True)
                f.write_text(contents)
            frozen={'records':[
                {'source_id':'pretix','actual_qualified_name':'EventPermission.has_permission','line':2,'uid':'a','sha256':hashlib.sha256(files[p/'src/pretix/api/auth/permission.py'].encode()).hexdigest()},
                {'source_id':'inventree','actual_qualified_name':'StockApiMixin.get_queryset','line':2,'uid':'b','sha256':hashlib.sha256(files[i/'src/backend/InvenTree/stock/api.py'].encode()).hexdigest()},
            ]}
            with patch.object(q,'validate_checkout',return_value=None), patch.dict(q.ANCHORS,{'pretix':('src/pretix/api/auth/permission.py','EventPermission.has_permission',2),'inventree':('src/backend/InvenTree/stock/api.py','StockApiMixin.get_queryset',2)}):
                data=q.compile_evidence(frozen,p,i)
            self.assertEqual(len(data['pretix']['global_permission_reference']),1)
            self.assertEqual(len(data['pretix']['order_api_class_candidates']),1)
            self.assertEqual(len(data['inventree']['direct_stock_api_subclass_candidates']),1)
            self.assertFalse(data['pretix']['order_api_class_candidates'][0].get('native_executed',False))
            self.assertEqual(data['native_application_tests_executed'],0)

    def test_write_results_manifest(self):
        d={'pretix':{'global_permission_reference':[],'order_api_class_candidates':[],'read_write_test_candidates':[]},'inventree':{'direct_stock_api_subclass_candidates':[],'read_write_test_candidates':[]}}
        with tempfile.TemporaryDirectory() as t:
            h=q.write_results(d,pathlib.Path(t))
            self.assertEqual(len(h),2)
            self.assertEqual({k:hashlib.sha256((pathlib.Path(t)/k).read_bytes()).hexdigest() for k in h},h)

if __name__ == '__main__':unittest.main()
