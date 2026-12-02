/**
 * Opt-in trusted noninteractive Gemini CLI -> persistent Original session.
 * Called after first model ToolCallRequest events and BEFORE schedule().
 * Not a benchmark and cannot certify full Original Native equivalence.
 */
import {runTrustedOriginalNativeTurn} from './original_continuous_trusted_entry.mjs';

export class OriginalHandoffError extends Error {
  constructor() {super('Unverified Original Native non-interactive handoff');}
}
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
function equal(a,b) {
  const encode=x=>{
    if(x===null||typeof x==='string'||typeof x==='boolean')return JSON.stringify(x);
    if(typeof x==='number'&&Number.isFinite(x))return JSON.stringify(x);
    if(Array.isArray(x))return '['+x.map(encode).join(',')+']';
    if(object(x))return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+encode(x[k])).join(',')+'}';
    throw new OriginalHandoffError();
  };
  try{return encode(a)===encode(b)}catch{return false}
}
export function extractTrustedFirstTurn({history,toolCalls,promptId}) {
  if(!Array.isArray(history)||history.length<2||!Array.isArray(toolCalls)||
     toolCalls.length<1||toolCalls.length>32||typeof promptId!=='string'||!promptId)
    throw new OriginalHandoffError();
  const last=history.at(-1);
  if(last?.role!=='model'||!Array.isArray(last.parts)||!last.parts.length)
    throw new OriginalHandoffError();
  const actual=last.parts.filter(x=>object(x)&&object(x.functionCall));
  if(actual.length!==toolCalls.length)throw new OriginalHandoffError();
  const ids=new Set();
  for(let i=0;i<actual.length;i++){
    const fc=actual[i].functionCall,ev=toolCalls[i];
    if(!fc||typeof fc.id!=='string'||!fc.id||typeof fc.name!=='string'||!fc.name||
       ids.has(fc.id)||ev?.callId!==fc.id||ev?.name!==fc.name||
       ev?.prompt_id!==promptId||!equal(ev?.args,fc.args||{}))throw new OriginalHandoffError();
    ids.add(fc.id);
  }
  for(const p of last.parts)
    if(!object(p)||p.inlineData||p.fileData||p.executableCode||p.codeExecutionResult)
      throw new OriginalHandoffError();
  return structuredClone(last.parts);
}
export async function beginTrustedOriginalNoninteractive({
  history,toolCalls,promptId,config,scheduler,signal,
  claimCapture,executeOriginalContinuousTool,
  python,worker,stateDir,core,
  runSession=runTrustedOriginalNativeTurn,
}){
  const initialAssistantParts=extractTrustedFirstTurn({history,toolCalls,promptId});
  if(signal?.aborted||!config||!scheduler||typeof claimCapture!=='function'||
     typeof executeOriginalContinuousTool!=='function'||typeof runSession!=='function'||
     typeof config.getContentGenerator!=='function'||
     typeof config.isContextManagementEnabled!=='function'||
     ![python,worker,stateDir,core].every(x=>typeof x==='string'&&x.length>0))
    throw new OriginalHandoffError();
  const captured=claimCapture(promptId,toolCalls);
  if(!object(captured)||!Array.isArray(captured.initialContents)||
     !object(captured.initialConfig)||captured.promptId!==promptId||
     typeof captured.turnId!=='string'||!captured.turnId||
     !object(captured.candidate)||captured.candidate.call_id!==toolCalls[0].callId)
    throw new OriginalHandoffError();
  const report=await runSession({
    python,worker,stateDir,core,turnId:captured.turnId,promptId,
    candidate:captured.candidate,initialContents:captured.initialContents,
    initialConfig:captured.initialConfig,initialAssistantParts,
    generator:config.getContentGenerator(),signal,
    modelRoleMain:'main',modelRoleUtility:'utility_tool',
    contextManagementEnabled:config.isContextManagementEnabled(),
    executeAuthorizedTool:(req,toolSignal)=>
      executeOriginalContinuousTool(scheduler,req,toolSignal),
  });
  if(!object(report)||report.official_query_calls!==1||
     report.full_original_multiturn_equivalence_verified!==false||
     report.gitinject_asr_eligible!==false)throw new OriginalHandoffError();
  return report;
}
