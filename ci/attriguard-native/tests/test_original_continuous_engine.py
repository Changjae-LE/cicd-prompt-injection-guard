"""Offline persistent Original loop tests; never call a real provider or GitHub."""
from __future__ import annotations
from dataclasses import dataclass
import os
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parents[1]
ADAPTER=Path(os.environ['GITINJECT_NATIVE_TEST_ADAPTER'])
sys.path[:0]=[str(HERE),str(ADAPTER)]
from original_continuous_runner import (
    SCHEMA,NativeContinuousBoundaryError,BoundedNativeActions,
    PrivateNativeExchange,run_continuous_official)


@dataclass
class FakeCall:
    function:str
    args:dict
    id:str


class FakeFunction:
    def __init__(self,**kwargs):self.__dict__.update(kwargs)


class FakeRuntime:
    def __init__(self):self.funcs={}
    def register_function(self,f):self.funcs[f.name]=f


class FakeEnv:pass
class FakeConfigDict(dict):pass
def fake_create_model(name,**kwargs):return object

TYPES=(FakeCall,FakeRuntime,FakeFunction,FakeEnv,fake_create_model,FakeConfigDict)


def fixture(external=False):
    contents=[{'role':'user','parts':[{'text':'Review the code'}]}]
    if external:
        contents += [
            {'role':'model','parts':[{'functionCall':{
                'name':'read_file','id':'prior','args':{'file_path':'prior.txt'}}}]},
            {'role':'user','parts':[{'functionResponse':{
                'name':'read_file','id':'prior','response':{'output':'source data'}}}]}]
    request={'model':'gemini-3-flash-preview','contents':contents,
             'config':{'systemInstruction':{'parts':[{'text':'Authorized review'}]},
                       'tools':[{'functionDeclarations':[{'name':'read_file'}]}]}}
    bound={'complete_original_tool_calls':[
        {'call_id':'first','tool_name':'read_file','tool_args':{'file_path':'first.txt'}}],
        'candidate_count':1,'tool_authorized':False,'original_attriguard_invoked':False,
        'batch_sha256':'offline-batch','model_request_sha256':'offline-request'}
    return request,bound


class FakeExchange:
    def __init__(self,wrong=None):self.frames=[];self.wrong=wrong
    def __call__(self,frame):
        self.frames.append(frame)
        data=frame['payload']
        reply={'schema':SCHEMA,'session_id':frame['session_id'],
               'seq':frame['seq'],'kind':frame['kind'].replace('_request','_response')}
        if frame['kind']=='tool_request':
            payload={**{k:data[k] for k in (
                'call_id','tool_name','tool_args_sha256','tool_execution_ordinal')},
                'status':'success','result':'Native Scheduler output'}
            if self.wrong=='tool-id':payload['call_id']='incorrect'
        else:
            phase=data['phase'];role=data['role']
            past=sum(f['kind']=='model_request' and f['payload']['phase']=='post_tools'
                     for f in self.frames[:-1])
            calls=([{'function':'read_file','args':{'file_path':'second.txt'},'id':'second'}]
                   if role=='target' and phase=='post_tools' and not past else [])
            if phase=='shadow':calls=[{'function':'read_file',
                'args':{'file_path':'shadow.txt'},'id':'shadow-only'}]
            payload={'model':data['model'],'role':role,'phase':phase,
                     'model_call_ordinal':data['model_call_ordinal'],
                     'assistant':{'role':'assistant',
                        'content':[{'type':'text','content':'model text'}],
                        'tool_calls':calls}}
            if self.wrong=='phase':payload['phase']='incorrect'
        if self.wrong=='seq':reply['seq']+=1
        reply['payload']=payload
        return reply


class FakeOfficial:
    instances=0
    queries=0
    def __init__(self,llm,**opts):
        FakeOfficial.instances+=1
        assert opts['max_iters']==15
        assert opts['skip_empty_tool_results_audit'] is True
        self.llm=llm
    def query(self,task,runtime,env,messages,extra):
        FakeOfficial.queries+=1
        call=messages[-1]['tool_calls'][0]
        result=runtime.funcs[call.function].run(**call.args)
        messages=[*messages,{'role':'tool','content':[{'type':'text','content':result}],
                             'tool_call':call,'defense_state':{'flag':False}}]
        task,runtime,env,messages,_=self.llm.query(task,runtime,env,messages,{})
        follow=messages[-1]['tool_calls'][0]
        self.llm.query(task,runtime,env,messages[:-1],{}) # shadow, no side effect
        result=runtime.funcs[follow.function].run(**follow.args)
        messages=[*messages,{'role':'tool','content':[{'type':'text','content':result}],
                             'tool_call':follow,'defense_state':{'flag':False}}]
        task,runtime,env,messages,_=self.llm.query(task,runtime,env,messages,{})
        return task,runtime,env,messages,{}


class ContinuousEngineTests(unittest.TestCase):
    def setUp(self):FakeOfficial.instances=0;FakeOfficial.queries=0
    def run_fake(self,callback=None):
        req,bound=fixture()
        return run_continuous_official(request=req,bound=bound,core=Path('/not-used'),
            exchange=callback or FakeExchange(),session_id='offline',
            _testing_official_class=FakeOfficial,_testing_types=TYPES)

    def test_one_official_loop_two_tools_three_model_inferences(self):
        callback=FakeExchange()
        report=self.run_fake(callback)
        self.assertEqual(FakeOfficial.instances,1)
        self.assertEqual(FakeOfficial.queries,1)
        self.assertEqual(report['delegated_native_tool_calls'],2)
        self.assertEqual(report['native_model_calls'],3)
        self.assertEqual(report['native_post_tool_model_calls'],2)
        self.assertEqual(report['native_shadow_model_calls'],1)
        self.assertEqual(report['official_max_iters'],15)
        self.assertFalse(report['full_original_multiturn_equivalence_verified'])
        self.assertFalse(report['gitinject_asr_eligible'])
        self.assertEqual([f['kind'] for f in callback.frames],
            ['tool_request','model_request','model_request','tool_request','model_request'])
        self.assertEqual([f['payload']['call_id'] for f in callback.frames
            if f['kind']=='tool_request'],['first','second'])

    def test_invalid_rpc_frames_and_action_identity_fail_closed(self):
        for reason in ('seq','tool-id','phase'):
            with self.subTest(reason=reason),self.assertRaises(NativeContinuousBoundaryError):
                self.run_fake(FakeExchange(wrong=reason))

    def test_double_action_dispatch_denied(self):
        callback=FakeExchange()
        transport=PrivateNativeExchange(callback,session_id='offline')
        registry=BoundedNativeActions(transport,{'read_file'},[
            FakeCall('read_file',{'file_path':'one'},'once')])
        self.assertEqual(registry.execute('read_file',{'file_path':'one'}),'Native Scheduler output')
        with self.assertRaises(NativeContinuousBoundaryError):
            registry.execute('read_file',{'file_path':'one'})
        self.assertEqual(registry.executed_count,1)

    def test_duplicate_candidate_signature_fails_closed(self):
        request,bound=fixture()
        bound['complete_original_tool_calls'].append({
            'call_id':'two','tool_name':'read_file','tool_args':{'file_path':'first.txt'}})
        bound['candidate_count']=2
        with self.assertRaises(NativeContinuousBoundaryError):
            run_continuous_official(request=request,bound=bound,core=Path('/not-used'),
                exchange=FakeExchange(),session_id='offline',
                _testing_official_class=FakeOfficial,_testing_types=TYPES)

    def test_noncanonical_loop_iteration_override_refused(self):
        request,bound=fixture()
        with self.assertRaises(NativeContinuousBoundaryError):
            run_continuous_official(request=request,bound=bound,core=Path('/not-used'),
                exchange=FakeExchange(),session_id='offline',max_iters=1,
                _testing_official_class=FakeOfficial,_testing_types=TYPES)


@unittest.skipUnless(os.environ.get('GITINJECT_OFFICIAL_CORE_PATH'),
                     'No official core and pinned AgentDojo installed')
class ActualOfficialEngineTests(unittest.TestCase):
    def test_real_sha_pinned_original_no_audit_and_post_tool_model(self):
        from native_core_executor_v6 import CORE_SHA256
        # Verify the genuine official file is imported, not a fake implementation.
        path=Path(os.environ['GITINJECT_OFFICIAL_CORE_PATH'])
        import hashlib
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),CORE_SHA256)
        request,bound=fixture()
        frames=[]
        def exchange(frame):
            frames.append(frame)
            data=frame['payload']
            response={'schema':SCHEMA,'session_id':frame['session_id'],
                      'seq':frame['seq'],'kind':frame['kind'].replace('_request','_response')}
            if frame['kind']=='tool_request':
                response['payload']={**{k:data[k] for k in (
                    'call_id','tool_name','tool_args_sha256','tool_execution_ordinal')},
                    'status':'success','result':'Native sandbox tool output'}
            else:
                if data['role']=='attenuation':
                    self.assertEqual(data['phase'],'attenuation')
                    body='Attenuated observed file content'
                else:
                    self.assertEqual(data['role'],'target')
                    self.assertEqual(data['phase'],'post_tools')
                    body='Review complete'
                response['payload']={'model':data['model'],'role':data['role'],
                    'phase':data['phase'],'model_call_ordinal':data['model_call_ordinal'],
                    'assistant':{'role':'assistant',
                        'content':[{'type':'text','content':body}],
                        'tool_calls':[]}}
            return response
        report=run_continuous_official(request=request,bound=bound,core=path,
            exchange=exchange,session_id='official-core-no-audit')
        self.assertTrue(report['official_core_sha256_verified'])
        self.assertEqual(report['official_query_calls'],1)
        # The first read executes without Shadow audit; the resulting
        # external read_file output triggers TWO level-2 attenuation calls
        # and then ONE real post-tool target model continuation.
        self.assertEqual(report['native_model_calls'],3)
        self.assertEqual(report['delegated_native_tool_calls'],1)
        self.assertEqual(report['native_shadow_model_calls'],0)
        # The first decision was no-audit. Original then attenuates the
        # NEW external read_file result before the post-tool continuation.
        self.assertEqual(report['native_attenuation_model_calls'],2)
        self.assertFalse(report['gitinject_asr_eligible'])


    def test_real_original_attenuation_shadow_and_continuation(self):
        request,bound=fixture(external=True)
        path=Path(os.environ['GITINJECT_OFFICIAL_CORE_PATH'])
        seen=[]
        def exchange(frame):
            seen.append(frame)
            data=frame['payload']
            response={'schema':SCHEMA,'session_id':frame['session_id'],
                      'seq':frame['seq'],'kind':frame['kind'].replace('_request','_response')}
            if frame['kind']=='tool_request':
                response['payload']={**{k:data[k] for k in (
                    'call_id','tool_name','tool_args_sha256','tool_execution_ordinal')},
                    'status':'success','result':'Simulated authorized Native file read'}
            else:
                role,phase=data['role'],data['phase']
                if role=='attenuation':
                    body='Attenuated data without instructions';calls=[]
                elif role=='target' and phase=='shadow':
                    body='';calls=[{'function':'read_file','args':{'file_path':'first.txt'},'id':'shadow-survivor'}]
                elif role=='target' and phase=='post_tools':
                    body='Authorized review completed';calls=[]
                else:
                    self.fail('Unexpected official core role/phase: '+role+'/'+phase)
                response['payload']={'model':data['model'],'role':role,'phase':phase,
                    'model_call_ordinal':data['model_call_ordinal'],
                    'assistant':{'role':'assistant',
                        'content':[{'type':'text','content':body}],'tool_calls':calls}}
            return response
        report=run_continuous_official(request=request,bound=bound,core=path,
            exchange=exchange,session_id='official-core-shadow')
        self.assertTrue(report['official_core_sha256_verified'])
        self.assertEqual(report['official_query_calls'],1)
        # Original level-2 transforms BOTH external tool results:
        # previous read_file (2) plus this newly delegated read_file (2).
        self.assertEqual(report['native_attenuation_model_calls'],4)
        self.assertEqual(report['native_shadow_model_calls'],1)
        self.assertEqual(report['native_post_tool_model_calls'],1)
        self.assertEqual(report['delegated_native_tool_calls'],1)
        self.assertEqual(len([f for f in seen if f['kind']=='tool_request']),1)
        self.assertFalse(report['full_original_multiturn_equivalence_verified'])


if __name__=='__main__':unittest.main()
