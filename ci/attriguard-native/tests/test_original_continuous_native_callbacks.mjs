import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createContinuousNativeCallbacks,ContinuousModelBoundaryError}
  from '../original_continuous_native_callbacks.mjs';

const model='gemini-3-flash-preview';
const candidate={function:'read_file',args:{file_path:'readme.txt'},id:'tool-a'};
const assistantParts=[{functionCall:{name:'read_file',args:candidate.args,id:'tool-a'},
  thoughtSignature:'provider-signed-original'}];
const setup=({generator,tool,signal={aborted:false}})=>createContinuousNativeCallbacks({
  generator,executeAuthorizedTool:tool,signal,promptId:'trusted-pr',
  initialContents:[{role:'user',parts:[{text:'Review only.'}]}],
  initialConfig:{systemInstruction:{parts:[{text:'Trusted system instruction'}]},
    tools:[{functionDeclarations:[{name:'read_file'}]}]},
  initialAssistantParts:assistantParts,modelRoleMain:'main',modelRoleUtility:'utility',contextManagementEnabled:false
});
const history=[
  {role:'system',content:[{type:'text',content:'Trusted system instruction'}]},
  {role:'user',content:[{type:'text',content:'Review only.'}]},
  {role:'assistant',content:[],tool_calls:[candidate]},
];
const argsSha=createHash('sha256').update(JSON.stringify(candidate.args)).digest('hex');
const toolRequest={model,call_id:'tool-a',tool_name:'read_file',
  tool_args:candidate.args,tool_args_sha256:argsSha,tool_execution_ordinal:1};

test('signed original model parts and real Scheduler response survive continuation',async()=>{
  let count=0;
  const api=setup({tool:async request=>{
    count++;assert.equal(request.callId,'tool-a');
    return {status:'success',request,response:{responseParts:[{
      functionResponse:{name:'read_file',id:'tool-a',response:{output:'safe'}}}]}};
  },generator:{generateContent:async (request,prompt,role)=>{
    assert.equal(role,'main');
    assert.equal(prompt,'trusted-pr');
    assert.equal(request.contents[1].parts[0].thoughtSignature,'provider-signed-original');
    assert.equal(request.contents[2].parts[0].functionResponse.id,'tool-a');
    return {candidates:[{content:{parts:[{text:'Review done'}]}}]};
  }}});
  const response=await api.tool(toolRequest);
  assert.equal(response.result,'{"output":"safe"}');
  const m=await api.model({model,role:'target',phase:'post_tools',
    model_call_ordinal:1,extra_args:{},messages:[
      ...history,
      {role:'tool',tool_call:candidate,content:[{type:'text',content:response.result}]},
    ]});
  assert.deepEqual(m.assistant.content,[{type:'text',content:'Review done'}]);
  assert.equal(count,1);
  await assert.rejects(api.tool({...toolRequest,tool_execution_ordinal:2}),ContinuousModelBoundaryError);
});

test('shadow model calls never execute tools or claim Scheduler permission',async()=>{
  let actualCalls=0;
  const api=setup({
    tool:async()=>{actualCalls++;throw Error('must not execute')},
    generator:{generateContent:async request=>{
      assert.equal(request.contents.length,1);
      return {candidates:[{content:{parts:[{text:'No tool needed'}]}}]};
    }},
  });
  const result=await api.model({model,role:'target',phase:'shadow',
    model_call_ordinal:1,extra_args:{},messages:history.slice(0,2)});
  assert.equal(result.assistant.tool_calls.length,0);
  assert.equal(actualCalls,0);
});

test('identity mismatch and unrecognized provider response fail closed',async()=>{
  const api=setup({tool:async()=>{throw Error('must not call')},generator:{
    generateContent:async()=>({candidates:[]})
  }});
  await assert.rejects(api.tool({...toolRequest,tool_args_sha256:'wrong'}),ContinuousModelBoundaryError);
  await assert.rejects(api.model({model,role:'target',phase:'shadow',
    model_call_ordinal:1,extra_args:{},messages:history.slice(0,2)}),ContinuousModelBoundaryError);
});


test('missing real Gemini Turn-assigned call ID is NOT synthesized or allowed',async()=>{
  const api=setup({tool:async()=>{throw Error('not allowed')},generator:{
    generateContent:async()=>({candidates:[{content:{parts:[{
      functionCall:{name:'read_file',args:{file_path:'no-id'}}
    }]}}]})
  }});
  await assert.rejects(api.model({model,role:'target',phase:'shadow',
    model_call_ordinal:1,extra_args:{},messages:history.slice(0,2)}),
    ContinuousModelBoundaryError);
});


test('unpinned SDK tool ID uses the exact Gemini CLI Turn name/id format',async()=>{
  const api=setup({tool:async()=>{throw Error('no tool authorization')},generator:{
    generateContent:async()=>({candidates:[{content:{parts:[{
      functionCall:{name:'read_file',args:{file_path:'any'}}
    }]}}]})
  }});
  const result=await api.model({model,role:'target',phase:'shadow',
    model_call_ordinal:1,extra_args:{},messages:history.slice(0,2)});
  assert.match(result.assistant.tool_calls[0].id,/^read_file__read_file_\d+_0$/);
});
