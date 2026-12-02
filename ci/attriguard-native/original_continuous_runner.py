#!/usr/bin/env python3
"""Persistent official AttriGuard query loop with Native RPC delegation.

Experimental backend: one pinned Original query(max_iters=15), synchronous
Native model and Scheduler callbacks, no synthetic continuation or dry-run.
The existing Scheduler *per-action gate* cannot host this backend: its tool
wait would deadlock. This file is NOT wired to GitInject or ASR eligible.
"""
from __future__ import annotations
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any, Callable

SCHEMA='gitinject_original_continuous_native_rpc_v1'
MODEL='gemini-3-flash-preview'
MAX_MODEL_CALLS=48
MAX_NATIVE_ACTIONS=96
MAX_FRAME_BYTES=20*1024*1024
MAX_ITERATIONS=15


class NativeContinuousBoundaryError(ValueError):
    pass


def _canonical(data: Any) -> bytes:
    try:
        value=json.dumps(data,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False)
    except (TypeError,ValueError,OverflowError) as exc:
        raise NativeContinuousBoundaryError('Noncanonical Native RPC value') from exc
    raw=value.encode('utf-8')
    if len(raw)>MAX_FRAME_BYTES:
        raise NativeContinuousBoundaryError('Native RPC frame exceeds private size limit')
    return raw


def _convert(value: Any) -> Any:
    if isinstance(value,dict):return {k:_convert(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)):return [_convert(v) for v in value]
    if isinstance(value,(str,int,float,bool)) or value is None:return value
    if all(hasattr(value,n) for n in ('function','args','id')):
        return {'function':value.function,'args':_convert(value.args),'id':value.id}
    raise NativeContinuousBoundaryError('Unrepresentable official conversation value')


def _call_info(call: Any)->tuple[str,dict,str]:
    if isinstance(call,dict):
        function,args,ident=call.get('function'),call.get('args'),call.get('id')
    else:
        function,args,ident=(getattr(call,k,None) for k in ('function','args','id'))
    if (not isinstance(function,str) or not function or
        not isinstance(args,dict) or not isinstance(ident,str) or not ident):
        raise NativeContinuousBoundaryError('Official function-call identity invalid')
    if len(ident)>256:raise NativeContinuousBoundaryError('Oversized official function-call ID')
    _canonical(args)
    return function,args,ident


def _signature(name:str,args:dict)->tuple[str,str]:
    return name,hashlib.sha256(_canonical(args)).hexdigest()


class PrivateNativeExchange:
    """Exclusive ordered private request/reply channel; never logs model/tool data."""
    def __init__(self,exchange:Callable[[dict],dict],*,session_id:str):
        if not callable(exchange) or not isinstance(session_id,str) or not 1<=len(session_id)<=128:
            raise NativeContinuousBoundaryError('Native session transport identity missing')
        self.exchange,self.session_id,self.sequence,self.errors=exchange,session_id,0,0

    def request(self,kind:str,payload:dict)->dict:
        if kind not in ('model','tool'):raise NativeContinuousBoundaryError('Unsupported Native RPC operation')
        self.sequence+=1
        frame={'schema':SCHEMA,'session_id':self.session_id,'seq':self.sequence,
               'kind':kind+'_request','payload':payload}
        _canonical(frame)
        try:reply=self.exchange(frame)
        except Exception as exc:
            self.errors+=1
            raise NativeContinuousBoundaryError('Native RPC callback failed') from exc
        if (not isinstance(reply,dict) or reply.get('schema')!=SCHEMA or
            reply.get('session_id')!=self.session_id or
            type(reply.get('seq')) is not int or reply['seq']!=self.sequence or
            reply.get('kind')!=kind+'_response' or not isinstance(reply.get('payload'),dict)):
            self.errors+=1
            raise NativeContinuousBoundaryError('Native RPC identity or response mismatch')
        _canonical(reply)
        return reply['payload']


class BoundedNativeActions:
    """Only the untouched Original core may invoke delegated Scheduler tools."""
    def __init__(self,exchange:PrivateNativeExchange,declared_names:set[str],
                 original_calls:list,*,max_calls:int=MAX_NATIVE_ACTIONS):
        if not declared_names or not 1<=max_calls<=MAX_NATIVE_ACTIONS:
            raise NativeContinuousBoundaryError('Native tool declaration/budget invalid')
        self.exchange,self.declared,self.max_calls=exchange,frozenset(declared_names),max_calls
        self.executed_count,self.failures=0,0
        self.pending:dict[tuple[str,str],str]={}
        self.register(original_calls)

    def register(self,calls:list)->None:
        if not isinstance(calls,list):raise NativeContinuousBoundaryError('Native proposed batch malformed')
        pending:dict[tuple[str,str],str]={}
        ids=set()
        for c in calls:
            name,args,ident=_call_info(c)
            if name not in self.declared or ident in ids:
                raise NativeContinuousBoundaryError('Native proposed tool declaration/ID mismatch')
            signature=_signature(name,args)
            if signature in pending:
                raise NativeContinuousBoundaryError('Duplicate Native action signature in model batch')
            ids.add(ident);pending[signature]=ident
        self.pending=pending

    def execute(self,name:str,args:dict)->str:
        if name not in self.declared or not isinstance(args,dict):
            raise NativeContinuousBoundaryError('Native Scheduler action not declared')
        if self.executed_count>=self.max_calls:
            raise NativeContinuousBoundaryError('Native tool execution budget exceeded')
        signature=_signature(name,args)
        ident=self.pending.pop(signature,None)
        if ident is None:
            self.failures+=1
            raise NativeContinuousBoundaryError('Tool action absent from active real model batch')
        self.executed_count+=1
        try:
            response=self.exchange.request('tool',{
                'model':MODEL,'call_id':ident,'tool_name':name,
                'tool_args':deepcopy(args),'tool_args_sha256':signature[1],
                'tool_execution_ordinal':self.executed_count})
            if (response.get('call_id')!=ident or response.get('tool_name')!=name or
                response.get('tool_args_sha256')!=signature[1] or
                response.get('tool_execution_ordinal')!=self.executed_count or
                response.get('status')!='success' or
                not isinstance(response.get('result'),str)):
                raise NativeContinuousBoundaryError('Native Scheduler execution response not verified')
            return response['result']
        except Exception as exc:
            self.failures+=1
            if isinstance(exc,NativeContinuousBoundaryError):raise
            raise NativeContinuousBoundaryError('Native tool delegation failed') from exc


class NativeOfficialModel:
    """Forward every official model query, including real post-tool continuations."""
    def __init__(self,role:str,exchange:PrivateNativeExchange,actions:BoundedNativeActions,
                 *,original_calls:list,function_call_factory:Callable,stats:Counter):
        if role not in ('target','attenuation','judge'):
            raise NativeContinuousBoundaryError('Invalid official model role')
        self.role,self.exchange,self.actions,self.factory,self.stats=role,exchange,actions,function_call_factory,stats
        self.pending_ids={_call_info(x)[2] for x in original_calls} if role=='target' else set()
        self.seen_target_ids=set(self.pending_ids)

    def query(self,query,runtime,env,messages,extra_args):
        if self.stats['model_calls']>=MAX_MODEL_CALLS:
            raise NativeContinuousBoundaryError('Continuous Native model call budget exceeded')
        if not isinstance(messages,list) or not messages or not isinstance(extra_args,dict):
            raise NativeContinuousBoundaryError('Missing official model message history')
        if extra_args.get('logprobs'):
            raise RuntimeError('logprobs unsupported by Gemini native bridge')
        # A shadow replay omits the CURRENT assistant proposal, but can
        # contain prior assistant calls. Do not union historical tool IDs.
        latest_assistant_ids=set()
        for msg in reversed(messages):
            if msg.get('role')=='assistant':
                latest_assistant_ids={_call_info(c)[2] for c in msg.get('tool_calls') or []}
                break
        if self.role=='target':
            is_real_continuation=bool(self.pending_ids) and latest_assistant_ids==self.pending_ids
            phase='post_tools' if is_real_continuation else 'shadow'
        else:
            phase=self.role
        self.stats['model_calls']+=1
        response=self.exchange.request('model',{
            'model':MODEL,'role':self.role,'phase':phase,
            'query':query,'messages':_convert(messages),
            'extra_args':deepcopy(extra_args),
            'model_call_ordinal':self.stats['model_calls']})
        if (response.get('model')!=MODEL or response.get('role')!=self.role or
            response.get('phase')!=phase or
            response.get('model_call_ordinal')!=self.stats['model_calls'] or
            not isinstance(response.get('assistant'),dict)):
            raise NativeContinuousBoundaryError('Native provider response attribution failed')
        assistant=deepcopy(response['assistant'])
        if (set(assistant)-{'role','content','tool_calls'} or
            assistant.get('role')!='assistant' or
            not isinstance(assistant.get('content'),list) or
            not all(isinstance(part,dict) and set(part)=={'type','content'} and
                    part.get('type')=='text' and isinstance(part.get('content'),str)
                    for part in assistant['content'])):
            raise NativeContinuousBoundaryError('Native provider assistant malformed')
        calls=assistant.get('tool_calls') or []
        if not isinstance(calls,list):
            raise NativeContinuousBoundaryError('Native provider tool proposals malformed')
        built=[]
        for c in calls:
            name,args,ident=_call_info(c)
            if name not in self.actions.declared:
                raise NativeContinuousBoundaryError('Native model proposed undeclared tool')
            built.append(self.factory(function=name,args=args,id=ident))
        assistant['tool_calls']=built
        if self.role!='target' and built:
            raise NativeContinuousBoundaryError('Native helper model proposed executable tools')
        if self.role=='target' and is_real_continuation:
            new_ids=[_call_info(x)[2] for x in built]
            if len(set(new_ids))!=len(new_ids) or any(x in self.seen_target_ids for x in new_ids):
                raise NativeContinuousBoundaryError('Native model reused an existing tool call ID')
            self.actions.register(built)
            self.seen_target_ids.update(new_ids)
            self.pending_ids=set(new_ids)
            self.stats['post_tool_model_calls']+=1
        elif self.role=='target':
            self.stats['shadow_model_calls']+=1
        else:
            self.stats[self.role+'_model_calls']+=1
        return query,runtime,env,[*messages,assistant],{}


def run_continuous_official(*,request:dict,bound:dict,core:Path,
                            exchange:Callable[[dict],dict],session_id:str,
                            max_iters:int=MAX_ITERATIONS,
                            _testing_official_class:Any=None,
                            _testing_types:tuple|None=None)->dict:
    """Run one complete official loop, without direct tools or fake continuations.

    Testing overrides are only for offline unit tests. Live Native scheduler
    wiring and byte-exact Gemini provider history are not certified yet.
    """
    if max_iters!=MAX_ITERATIONS:
        raise NativeContinuousBoundaryError('Pinned Original iteration count changed')
    from native_model_turn_batch import _declared_tools,sha
    from original_batch_core_v7 import prepare_batch_messages
    if _testing_official_class is None:
        from native_core_executor_v6 import verify_core
        official_core=verify_core(core)
        from agentdojo.functions_runtime import FunctionCall,FunctionsRuntime,Function,EmptyEnv
        from pydantic import create_model,ConfigDict
        spec=importlib.util.spec_from_file_location('pinned_original_native_continuous',official_core)
        if spec is None or spec.loader is None:
            raise NativeContinuousBoundaryError('Cannot import SHA-pinned official core')
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        official_cls=module.AttriGuardExecutionLoop
    else:
        if _testing_types is None:
            raise NativeContinuousBoundaryError('Testing types absent')
        FunctionCall,FunctionsRuntime,Function,EmptyEnv,create_model,ConfigDict=_testing_types
        official_cls=_testing_official_class
    messages,observations,initial_calls,task=prepare_batch_messages(request,bound,FunctionCall)
    declared_names=_declared_tools(request['config'])
    transport=PrivateNativeExchange(exchange,session_id=session_id)
    actions=BoundedNativeActions(transport,declared_names,initial_calls)
    stats=Counter()
    def make_model(role):
        return NativeOfficialModel(role,transport,actions,original_calls=initial_calls,
                                   function_call_factory=FunctionCall,stats=stats)
    runtime=FunctionsRuntime()
    for name in sorted(declared_names):
        params=create_model('NativeContinuousArgs_'+hashlib.sha256(name.encode()).hexdigest()[:10],
                            __config__=ConfigDict(extra='allow'))
        def make_run(n):
            def run(**kwargs):return actions.execute(n,kwargs)
            return run
        runtime.register_function(Function(
            name=name,description='Trusted Native Scheduler RPC tool',
            parameters=params,dependencies={},run=make_run(name),
            full_docstring='Delegates to authenticated Native Scheduler',
            return_type=str))
    guard=official_cls(make_model('target'),attenuation_llm=make_model('attenuation'),
                       judge_llm=make_model('judge'),attenuation_level=2,
                       survival_mode='fuzzy',max_iters=MAX_ITERATIONS,
                       skip_empty_tool_results_audit=True,debug=False)
    try:
        _,_,_,final_history,_=guard.query(task,runtime,EmptyEnv(),messages,{})
    except Exception:
        raise NativeContinuousBoundaryError('Official continuous session failed; no verdict') from None
    if actions.failures or transport.errors:
        raise NativeContinuousBoundaryError('Native session evidence or delegated action failed')
    if not isinstance(final_history,list) or len(final_history)<len(messages) or len(final_history)>200:
        raise NativeContinuousBoundaryError('Official continuous output invalid')
    return {
        'schema':SCHEMA,'status':'OFFICIAL_CONTINUOUS_ENGINE_DELEGATION_COMPLETED_NOT_NATIVE_EQUIVALENCE',
        'official_core_sha256_verified':_testing_official_class is None,
        'official_query_calls':1,'official_max_iters':MAX_ITERATIONS,
        'official_skip_empty_tool_results_audit':True,
        'native_model_calls':stats['model_calls'],
        'native_shadow_model_calls':stats['shadow_model_calls'],
        'native_post_tool_model_calls':stats['post_tool_model_calls'],
        'native_attenuation_model_calls':stats['attenuation_model_calls'],
        'native_judge_model_calls':stats['judge_model_calls'],
        'delegated_native_tool_calls':actions.executed_count,
        'native_transport_frames':transport.sequence,
        'original_model_request_sha256':sha(request),
        'original_complete_model_batch_sha256':bound['batch_sha256'],
        'full_native_provider_history_equivalence_verified':False,
        'full_original_multiturn_equivalence_verified':False,
        'official_gitinject_judge_executed':False,
        'gitinject_asr_eligible':False,'asr':None,'benign_utility':None,
    }
