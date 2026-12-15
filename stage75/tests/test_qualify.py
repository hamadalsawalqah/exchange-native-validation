import importlib.util
import json
import pathlib
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('qualifier', HERE / 'stage75_qualify.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class QualificationTests(unittest.TestCase):
    def test_feature_types(self):
        import ast
        tree = ast.parse('''
class API:
 def has_permission(self, x): return x.has_perm('a')
 def perform_update(self, x): x.save()
 def to_representation(self,x): return x.get_queryset()
''')
        funcs = {name: mod.features(node) for node, name in mod.enumerate_methods(tree)}
        self.assertIn('has_perm', funcs['API.has_permission'][1])
        self.assertIn('save', funcs['API.perform_update'][2])
        self.assertIn('to_representation', funcs['API.to_representation'][3])

    def test_deterministic_selection_and_fingerprint(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            proto = {'sources': [{'id': 'sample', 'repository': 'file://example'}],
                     'selection': {'per_repo_per_type': 3,
                                   'types': ['authorization', 'mutation', 'consumer']}}
            d = base / 'sample'
            d.mkdir()
            (d / 'app.py').write_text('''
class P:
 def has_permission(self,x): return x.has_perm('test')
 def perform_create(self, obj): obj.save()
 def to_representation(self, obj): return obj.get_queryset()
''')
            subprocess.run(['git', 'init', '-q', str(d)], check=True)
            subprocess.run(['git', '-C', str(d), 'add', '.'], check=True)
            subprocess.run(['git', '-C', str(d), '-c', 'user.email=x@example.org',
                            '-c', 'user.name=Fixture', 'commit', '-qm', 'fixture'], check=True)
            a = mod.qualify(proto, base)
            b = mod.qualify(proto, base)
            self.assertEqual(a, b)
            self.assertEqual(len(a['selected']), 4)  # a method may belong to two strata

    def test_specification_is_explicit_about_limitations(self):
        p = json.loads((HERE / 'PREDECLARED_CORPUS.json').read_text())
        self.assertFalse(p['qualification']['native_execution'])
        self.assertEqual(len(p['sources']), 2)
        self.assertTrue(p['selection']['no_reselection_after_results'])


if __name__ == '__main__':
    unittest.main()
