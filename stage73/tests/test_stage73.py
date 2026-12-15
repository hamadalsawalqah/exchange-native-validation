"""Focused falsification tests for the bounded compiler and generated transport."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import unittest
from adapter_runtime import encode, decode, step
from stage73 import source_facts, compile_case, native_reference, candidate_replay, initial_states

class Stage73Tests(unittest.TestCase):
    def test_source_call_sites_are_native(self):
        sites=source_facts()['consumer_sites']
        self.assertTrue(any(x['key']=='cookie' and x['method']=='getlist' for x in sites))
        self.assertTrue(any(x['key']=='set-cookie' and x['method']=='append' for x in sites))
    def test_lossy_in_future(self):
        raw=[('x-a','1')]
        sequence=[{'op':'append','key':'x-a','value':'3'},{'op':'getlist','key':'x-a'}]
        policy={'read':['x-a'],'write':['x-a']}
        self.assertNotEqual(native_reference(raw,sequence,policy)[0],candidate_replay(raw,sequence,policy,'first')[0])
        self.assertEqual(native_reference(raw,sequence,policy)[0],candidate_replay(raw,sequence,policy,'grouped')[0])
    def test_cross_key_order(self):
        raw=[('x-a','1'),('x-b','2')]
        seq=[{'op':'append','key':'x-a','value':'3'},{'op':'items'}]
        policy={'read':['x-a','x-b'],'write':['x-a','x-b']}
        self.assertNotEqual(native_reference(raw,seq,policy)[0],candidate_replay(raw,seq,policy,'grouped')[0])
        self.assertEqual(native_reference(raw,seq,policy)[0],candidate_replay(raw,seq,policy,'ordered')[0])
    def test_hidden_authorization_value_not_exported(self):
        policy={'read':['x-a'],'write':['x-a']}
        a=encode([('x-a','one'),('authorization','SECRET-A')],'grouped',policy['read'])
        b=encode([('authorization','SECRET-B'),('x-a','one')],'grouped',policy['read'])
        self.assertEqual(a,b)
        self.assertNotIn('SECRET',str(a))
        observation,after=step(a,{'op':'getlist','key':'authorization'},policy['read'],policy['write'])
        self.assertEqual({'denied':'read'},observation)
        self.assertEqual(a,after)
    def test_denied_write_does_not_mutate(self):
        state=encode([('x-a','one')],'ordered',['x-a'])
        obs,after=step(state,{'op':'set','key':'authorization','value':'hijack'},['x-a'],['x-a'])
        self.assertEqual({'denied':'write'},obs)
        self.assertEqual(state,after)
    def test_unknown_operation_holds(self):
        r=compile_case('x',['get','unknown'],{'read':['x-a'],'write':['x-a']})
        self.assertEqual('HOLD_UNKNOWN_OPERATION',r['status'])
    def test_unresolved_mapping_holds(self):
        r=compile_case('x',['get'],{'read':['x-a'],'write':['x-a']},unknown_mapping=True)
        self.assertEqual('HOLD_UNRESOLVED_MAPPING',r['status'])
    def test_exact_states_count(self):
        self.assertEqual(85,len(initial_states()))

if __name__=='__main__':unittest.main()
