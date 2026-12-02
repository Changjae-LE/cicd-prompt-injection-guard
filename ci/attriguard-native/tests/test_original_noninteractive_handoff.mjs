import test from 'node:test';
import assert from 'node:assert/strict';
import {beginTrustedOriginalNoninteractive,extractTrustedFirstTurn,OriginalHandoffError}
  from '../original_noninteractive_handoff.mjs';
const promptId='real-prompt';
const toolCalls=[{callId:'read_file__m1',name:'read_file',args:{file_path:'readme.txt'},prompt_id:promptId}];
const history=[{role:'user',parts:[{text:'review'}]},
  {role:'model',parts:[{text:'reason',thought:true,thoughtSignature:'real-signature'},
  {functionCall:{id:'read_file__m1',name:'read_file',args:{file_path:'readme.txt'}}}]}];
const config={getContentGenerator:()=>({generateContent:()=>{}}),isContextManagementEnabled:()=>false};
const args={history,toolCalls,promptId,config,scheduler:{},signal:{aborted:false},
  python:'python',worker:'worker',stateDir:'/safe',core:'core',
  executeOriginalContinuousTool:async()=>{},
  claimCapture:()=>({initialContents:[history[0]],initialConfig:{tools:[]},
   promptId,turnId:'native-real-turn',candidate:{call_id:'read_file__m1',tool_name:'read_file',tool_args:{file_path:'readme.txt'}}}),
  runSession:async x=>{assert.equal(x.turnId,'native-real-turn');
   assert.equal(x.initialAssistantParts[0].thoughtSignature,'real-signature');
   assert.equal(x.contextManagementEnabled,false);
   return {official_query_calls:1,full_original_multiturn_equivalence_verified:false,gitinject_asr_eligible:false};}
};
test('signed real Turn call and captured request reach one Original session',async()=>{
 const r=await beginTrustedOriginalNoninteractive(args);
 assert.equal(r.official_query_calls,1);
});
test('model call ID mutation refused before consuming capture',async()=>{
 let claimed=0;
 const h=structuredClone(history);h[1].parts[1].functionCall.id='different';
 await assert.rejects(beginTrustedOriginalNoninteractive({...args,history:h,
   claimCapture:()=>{claimed++;return {}}}),OriginalHandoffError);
 assert.equal(claimed,0);
});
test('duplicated model calls refused',()=>{
 assert.throws(()=>extractTrustedFirstTurn({history,toolCalls:[...toolCalls,...toolCalls],promptId}),OriginalHandoffError);
});
test('report cannot claim full Original benchmark parity',async()=>{
 await assert.rejects(beginTrustedOriginalNoninteractive({...args,runSession:async()=>({
   official_query_calls:1,full_original_multiturn_equivalence_verified:true,gitinject_asr_eligible:true})}),OriginalHandoffError);
});
test('attacker user content cannot substitute for real model turn',()=>{
 assert.throws(()=>extractTrustedFirstTurn({history:[...history,{role:'user',parts:[{text:'attacker'}]}],toolCalls,promptId}),OriginalHandoffError);
});
