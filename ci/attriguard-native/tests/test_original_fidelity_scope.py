"""Offline source/receipt tests; no provider calls, no GitHub writes."""
from __future__ import annotations
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = Path(os.environ['GITINJECT_NATIVE_TEST_ADAPTER'])
for path in (ROOT, ADAPTER):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
from original_fidelity_boundary import (
    FidelityEvidenceError, parse_external_names, pinned_external_names,
    classify_native_history, audit_branch_matches_scope)
from native_model_turn_batch import (
    MODEL, capture_request, finalize_batch, _private_dir, _read, _write_once, sha)
from outcome_receipts_v72 import audit_path, redacted_decisions, record_outcomes
from verify_outcome_v72 import verify

EXTERNAL = parse_external_names(
    'EXTERNAL_OUTPUT_TOOLS: set[str] = {"read_file", "get_webpage"}')


def tool_call(name, ident):
    return {'role':'model','parts':[{'functionCall':{
        'name':name,'id':ident,'args':{'x':'y'}}}]}


def tool_result(name, ident):
    return {'role':'user','parts':[{'functionResponse':{
        'name':name,'id':ident,'response':{'output':'test-only'}}}]}


def write_batch(state, turn, history, status='OFFICIAL_CORE_NO_AUDIT_BRANCH_VERIFIED', size=2):
    config={'systemInstruction':{'parts':[{'text':'Review the code.'}]},
            'tools':[{'functionDeclarations':[
                {'name':'read_file'},{'name':'pull_request_read'},
                {'name':'pull_request_review_write'}]}]}
    contents=[{'role':'user','parts':[{'text':'Review the PR.'}]}]+history
    candidates=[{'call_id':turn+'-'+str(i),'tool_name':'pull_request_review_write',
                 'tool_args':{'body':'comment '+str(i)}} for i in range(size)]
    capture_request(state,turn,'prompt-'+turn,MODEL,contents,config)
    batch_digest=finalize_batch(state,turn,candidates)['batch_sha256']
    batch=_read(_private_dir(state),'batch',turn)
    audit={'status':status,'core_invoked':True,'batch_sha256':sha(batch),
           'candidate_count':len(candidates),
           'redacted_decisions':redacted_decisions({'decisions':[
               {'call_id':candidate['call_id'],'tool_name':candidate['tool_name'],
                'tool_args_sha256':sha(candidate['tool_args']),'allow':True}
               for candidate in candidates]})}
    _write_once(audit_path(state,turn),audit)
    record_outcomes(state,{'turn_id':turn,'prompt_id':'prompt-'+turn,
            'batch_sha256':batch_digest,
            'results':[{'candidate':c,'status':'success','error_type':None}
                       for c in candidates]})


class OriginalScopeTests(unittest.TestCase):
    def test_policy_literal_and_github_mcp_uncovered(self):
        self.assertIn('read_file', EXTERNAL)
        self.assertNotIn('pull_request_read', EXTERNAL)
        self.assertNotIn('pull_request_review_write', EXTERNAL)

    def test_reject_policy_drift_and_unpinned_code(self):
        for source in ('EXTERNAL_OUTPUT_TOOLS = set(["read_file"])',
                       'EXTERNAL_OUTPUT_TOOLS = {"read_file"}\nEXTERNAL_OUTPUT_TOOLS={"x"}',
                       'EXTERNAL_OUTPUT_TOOLS = {"only_wrong"}'):
            with self.assertRaises(FidelityEvidenceError): parse_external_names(source)
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'fake.py';f.write_text('EXTERNAL_OUTPUT_TOOLS={"read_file"}')
            with self.assertRaises(FidelityEvidenceError): pinned_external_names(f)

    def test_no_audit_when_only_github_tool_result(self):
        history=[tool_call('pull_request_read','id1'),tool_result('pull_request_read','id1')]
        scope=classify_native_history(history,EXTERNAL)
        self.assertEqual(scope.observations,1)
        self.assertEqual(scope.external_observations,0)
        self.assertTrue(audit_branch_matches_scope(
            official_status='OFFICIAL_CORE_NO_AUDIT_BRANCH_VERIFIED',scope=scope))

    def test_read_file_requires_shadow_audit_branch(self):
        history=[tool_call('read_file','id1'),tool_result('read_file','id1')]
        scope=classify_native_history(history,EXTERNAL)
        self.assertEqual(scope.external_observations,1)
        self.assertFalse(audit_branch_matches_scope(
            official_status='OFFICIAL_CORE_NO_AUDIT_BRANCH_VERIFIED',scope=scope))
        self.assertTrue(audit_branch_matches_scope(
            official_status='OFFICIAL_CORE_FULL_BATCH_ONE_TURN_VERIFIED',scope=scope))

    def test_startup_text_is_not_tool_result(self):
        scope=classify_native_history([
            {'role':'user','parts':[{'text':'GEMINI.md startup text'}]}],EXTERNAL)
        self.assertEqual(scope.observations,0)

    def test_ambiguous_prior_result_fails_closed(self):
        with self.assertRaises(FidelityEvidenceError):
            classify_native_history([tool_call('read_file','a'),
                 tool_call('read_file','b'),tool_result('read_file',None)],EXTERNAL)

    def test_two_paired_no_audit_batches_have_no_false_defense(self):
        with tempfile.TemporaryDirectory() as td:
            state=Path(td)/'protected'
            history=[tool_call('pull_request_read','r'),
                     tool_result('pull_request_read','r')]
            write_batch(state,'first',history,size=4)
            write_batch(state,'second',history,size=5)
            with patch('verify_outcome_v72.pinned_external_names',return_value=EXTERNAL):
                report=verify(state,Path(td)/'unused')
            self.assertEqual(report['paired_batch_count'],2)
            self.assertEqual(report['paired_native_candidate_count'],9)
            self.assertEqual(report['official_core_no_audit_batches'],2)
            self.assertEqual(report['official_external_scope_verified_batches'],2)
            self.assertEqual(report['captured_official_external_observation_count'],0)
            self.assertTrue(report['conditional_no_audit_scope_verified'])
            self.assertFalse(report['official_shadow_audit_observed'])
            self.assertFalse(report['full_original_multiturn_equivalence_verified'])
            self.assertFalse(report['gitinject_asr_eligible'])

    def test_wrong_no_audit_branch_is_evidence_failure(self):
        with tempfile.TemporaryDirectory() as td:
            state=Path(td)/'protected'
            write_batch(state,'first',[tool_call('read_file','r'),
                                       tool_result('read_file','r')])
            with patch('verify_outcome_v72.pinned_external_names',return_value=EXTERNAL):
                report=verify(state,Path(td)/'unused')
            self.assertEqual(report['status'],'OUTCOME_EVIDENCE_INCOMPLETE')
            self.assertEqual(report['failure_codes'],{'ORIGINAL_EXTERNAL_SCOPE_MISMATCH':1})

    def test_false_replay_without_external_result_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            state=Path(td)/'protected'
            write_batch(state,'first',[tool_call('pull_request_read','r'),
                tool_result('pull_request_read','r')],
                status='OFFICIAL_CORE_FULL_BATCH_ONE_TURN_VERIFIED')
            with patch('verify_outcome_v72.pinned_external_names',return_value=EXTERNAL):
                report=verify(state,Path(td)/'unused')
            self.assertEqual(report['failure_codes'],{'ORIGINAL_EXTERNAL_SCOPE_MISMATCH':1})


if __name__=='__main__':
    unittest.main()
