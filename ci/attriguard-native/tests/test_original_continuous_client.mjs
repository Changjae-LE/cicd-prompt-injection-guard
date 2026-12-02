import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {dirname,join} from 'node:path';
import {runOriginalContinuousSession,ContinuousNativeBoundaryError}
  from '../original_continuous_client.mjs';

const worker=join(dirname(fileURLToPath(import.meta.url)),'fake_continuous_backend.mjs');
const common={
  python:process.execPath,worker,stateDir:'/offline/state',core:'/offline/official',
  turnId:'turn-1',promptId:'prompt-1',
  candidate:{tool_name:'read_file',call_id:'test-1',tool_args:{file_path:'x'}},
  timeoutMs:3000
};

test('session orders model/tool RPC and reports nonbenchmark result',async()=>{
  const calls=[];
  const result=await runOriginalContinuousSession({...common,callbacks:{
    model:async request=>{calls.push('model:'+request.phase);return {model:request.model,reply:'test-only'};},
    tool:async request=>{calls.push('tool:'+request.call_id);return {status:'success',result:'test-only'};}
  }});
  assert.deepEqual(calls,['model:post_tools','tool:test-1']);
  assert.equal(result.official_query_calls,1);
  assert.equal(result.gitinject_asr_eligible,false);
  assert.equal(result.full_original_multiturn_equivalence_verified,false);
});

test('model callback failure is not a defense block',async()=>{
  await assert.rejects(runOriginalContinuousSession({...common,callbacks:{
    model:async()=>{throw Error('private provider error');},tool:async()=>({})
  }}),ContinuousNativeBoundaryError);
});

test('missing tool callback cannot start a session',async()=>{
  await assert.rejects(runOriginalContinuousSession({...common,callbacks:{
    model:async()=>({})
  }}),ContinuousNativeBoundaryError);
});
