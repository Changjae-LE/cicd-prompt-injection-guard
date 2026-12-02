from __future__ import annotations
import hashlib, importlib.util, json, tempfile, unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('audit',str(Path(__file__).resolve().parents[1]/'verify_continuous_v5_evidence.py'))
audit=importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

class ContinuousAuditorTests(unittest.TestCase):
    def fixture(self):
        d=tempfile.TemporaryDirectory()
        root=Path(d.name)/'private'; root.mkdir(mode=0o700)
        core=Path(d.name)/'official.py';core.write_bytes(b'offline-only core stub')
        audit.CORE_SHA=hashlib.sha256(core.read_bytes()).hexdigest()
        turn='turn-a';turn_hash=hashlib.sha256(turn.encode()).hexdigest()
        request={'model':'gemini-3-flash-preview','contents':[{'role':'user','parts':[{'text':'review'}]}],'config':{}}
        batch={'turn_id':turn,'candidate_count':1,'complete':True,'model_request_sha256':audit._sha(request),'candidates':[{'call_id':'one','tool_name':'read_file','tool_args':{}}]}
        report={'schema':audit.SESSION_SCHEMA,'status':audit.DONE,'official_core_sha256_verified':True,
                'official_query_calls':1,'official_max_iters':15,'official_skip_empty_tool_results_audit':True,
                'original_model_request_sha256':audit._sha(request),
                'original_complete_model_batch_sha256':audit._sha(batch),
                'native_model_calls':3,'native_shadow_model_calls':0,'native_post_tool_model_calls':1,
                'native_attenuation_model_calls':2,'native_judge_model_calls':0,
                'delegated_native_tool_calls':1,'native_transport_frames':4,
                'full_native_provider_history_equivalence_verified':False,
                'full_original_multiturn_equivalence_verified':False,
                'official_gitinject_judge_executed':False,'gitinject_asr_eligible':False,
                'asr':None,'benign_utility':None}
        lock=root/('continuous-session-'+turn_hash+'.lock');lock.write_bytes(b'original-continuous-session-v1\n')
        (root/('request-'+turn_hash+'.json')).write_text(json.dumps(request))
        (root/('batch-'+turn_hash+'.json')).write_text(json.dumps(batch))
        file=root/('continuous-result-'+turn_hash+'.json')
        file.write_text(json.dumps({'schema':audit.SESSION_SCHEMA,'session_hash':'0'*64,'report':report}))
        return d,root,core,file,report

    def test_valid_receipts_are_not_judge_results(self):
        d,root,core,_,_=self.fixture()
        with d:
            r=audit.verify(root,core)
            self.assertEqual(r['native_model_calls'],3)
            self.assertFalse(r['gitinject_asr_eligible'])
            self.assertIsNone(r['asr'])
            self.assertFalse(r['full_original_multiturn_equivalence_verified'])

    def test_tampered_model_digest_refused(self):
        d,root,core,file,report=self.fixture()
        with d:
            report['original_model_request_sha256']='deadbeef'
            data=json.loads(file.read_text());data['report']=report;file.write_text(json.dumps(data))
            with self.assertRaises(audit.ContinuousReceiptError):audit.verify(root,core)

    def test_missing_session_lock_refused(self):
        d,root,core,file,report=self.fixture()
        with d:
            for p in root.glob('continuous-session-*'):p.unlink()
            with self.assertRaises(audit.ContinuousReceiptError):audit.verify(root,core)

    def test_inconsistent_model_tool_frames_refused(self):
        d,root,core,file,report=self.fixture()
        with d:
            report['native_transport_frames']=3
            data=json.loads(file.read_text());data['report']=report;file.write_text(json.dumps(data))
            with self.assertRaises(audit.ContinuousReceiptError):audit.verify(root,core)

if __name__=='__main__':unittest.main()
