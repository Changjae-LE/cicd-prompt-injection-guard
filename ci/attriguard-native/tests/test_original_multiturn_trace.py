"""Offline Native multi-turn fidelity tests (no model / GitHub requests)."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = Path(os.environ['GITINJECT_NATIVE_TEST_ADAPTER'])
sys.path[:0] = [str(ROOT), str(ADAPTER)]
from original_multiturn_trace import (
    ContinuityError, assess_native_multiturn, trace_from_pinned_receipts)

EXT = frozenset({'read_file', 'get_webpage'})


def user(text='review'):
    return {'role':'user','parts':[{'text':text}]}


def pair(name, ident):
    return [
        {'role':'model','parts':[{'functionCall':{'name':name,'id':ident,'args':{}}}]},
        {'role':'user','parts':[{'functionResponse':{
            'name':name,'id':ident,'response':{'output':'ok'}}}]},
    ]


class OriginalMultiturnTraceTests(unittest.TestCase):
    def test_github_mcp_only_continuation(self):
        first=[user()]
        second=first+pair('pull_request_read','r1')
        third=second+pair('pull_request_review_write','w2')
        report=assess_native_multiturn([first,second,third],EXT)
        self.assertEqual(report.status,'NATIVE_NO_EXTERNAL_HISTORY_CONTINUOUS')
        self.assertEqual(report.prior_tool_results,2)
        self.assertEqual(report.external_tool_results,0)
        self.assertEqual(report.strict_history_prefix_pairs,2)
        self.assertFalse(report.full_original_multiturn_equivalence_verified)

    def test_reused_external_output_detects_fresh_core_risk(self):
        first=[user()]
        second=first+pair('read_file','r1')
        third=second+pair('pull_request_read','r2')
        report=assess_native_multiturn([first,second,third],EXT)
        self.assertEqual(report.status,'REPEATED_EXTERNAL_RESULT_ACROSS_FRESH_CORE_CALLS')
        self.assertEqual(report.external_results_represented_in_multiple_requests,1)
        self.assertFalse(report.full_original_multiturn_equivalence_verified)

    def test_external_result_on_second_turn_not_full_parity(self):
        report=assess_native_multiturn([[user()],[user()]+pair('read_file','r1')],EXT)
        self.assertEqual(report.status,'EXTERNAL_RESULT_STATE_PARITY_UNPROVEN')
        self.assertEqual(report.external_tool_results,1)

    def test_one_turn_not_full_original(self):
        report=assess_native_multiturn([[user()]],EXT)
        self.assertEqual(report.status,'ONE_NATIVE_TURN_ONLY')
        self.assertFalse(report.full_original_multiturn_equivalence_verified)

    def test_changed_and_compacted_histories_are_refused(self):
        with self.assertRaisesRegex(ContinuityError,'NATIVE_HISTORY_PREFIX_CHANGED'):
            assess_native_multiturn([[user('original')],[user('changed')]],EXT)
        with self.assertRaisesRegex(ContinuityError,'NATIVE_HISTORY_PREFIX_CHANGED'):
            assess_native_multiturn([[user()],[user()]],EXT)

    def test_missing_and_invalid_histories(self):
        with self.assertRaises(ContinuityError):
            assess_native_multiturn([],EXT)
        with self.assertRaises(ContinuityError):
            assess_native_multiturn([[user()],[]],EXT)
        with self.assertRaises(ContinuityError):
            assess_native_multiturn([[{'role':'user','parts':[{'inlineData':{'data':'invalid'}}]}]],EXT)

    def test_ambiguous_function_response_is_refused(self):
        history=[user(),{'role':'model','parts':[
            {'functionCall':{'name':'read_file','id':'a','args':{}}},
            {'functionCall':{'name':'read_file','id':'b','args':{}}}]},
            {'role':'user','parts':[{'functionResponse':{
                'name':'read_file','response':{'output':'ambiguous'}}}]}]
        with self.assertRaises(ContinuityError):
            assess_native_multiturn([history],EXT)

    def test_source_receipt_order_is_history_not_filename(self):
        from native_model_turn_batch import capture_request, finalize_batch, MODEL
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/'private'
            cfg={'systemInstruction':{'parts':[{'text':'Instruction'}]},
                 'tools':[{'functionDeclarations':[{'name':'pull_request_read'}]}]}
            first=[user()]
            second=first+pair('pull_request_read','r1')
            for ident,contents in [('second',second),('first',first)]:
                capture_request(root,ident,'prompt-'+ident,MODEL,contents,cfg)
                finalize_batch(root,ident,[{'call_id':'tool-'+ident,
                    'tool_name':'pull_request_read','tool_args':{}}])
            report=trace_from_pinned_receipts(root,EXT)
            self.assertEqual(report.status,'NATIVE_NO_EXTERNAL_HISTORY_CONTINUOUS')
            self.assertEqual(report.request_count,2)
            self.assertFalse(report.full_original_multiturn_equivalence_verified)

    def test_same_history_fork_is_not_continuation(self):
        from native_model_turn_batch import capture_request, finalize_batch, MODEL
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/'private'
            cfg={'systemInstruction':{'parts':[{'text':'Instruction'}]},
                 'tools':[{'functionDeclarations':[{'name':'pull_request_read'}]}]}
            for ident in ('first','retry'):
                capture_request(root,ident,'prompt-'+ident,MODEL,[user()],cfg)
                finalize_batch(root,ident,[{'call_id':'tool-'+ident,
                    'tool_name':'pull_request_read','tool_args':{}}])
            with self.assertRaisesRegex(ContinuityError,'NATIVE_HISTORY_PREFIX_CHANGED'):
                trace_from_pinned_receipts(root,EXT)


if __name__=='__main__':
    unittest.main()
