/**
 * Trusted Gemini CLI 0.62.0 entry for the official continuous Original query.
 * It MUST run before the normal Scheduler dispatch, never inside its gate.
 * This is experimental: official GitInject Judge has NOT been executed.
 */
import {runOriginalContinuousSession} from './original_continuous_client.mjs';
import {createContinuousNativeCallbacks} from './original_continuous_native_callbacks.mjs';

export class OriginalContinuousEntrypointError extends Error {
  constructor() {super('Original continuous Native entrypoint not certified');}
}
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
function equal(a,b) {
  try {
    const json=v=>{
      if(v===null||typeof v==='string'||typeof v==='boolean')return JSON.stringify(v);
      if(typeof v==='number'&&Number.isFinite(v))return JSON.stringify(v);
      if(Array.isArray(v))return '['+v.map(json).join(',')+']';
      if(object(v))return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+json(v[k])).join(',')+'}';
      throw Error('noncanonical');
    };
    return object(a)&&object(b)&&json(a)===json(b);
  } catch {return false;}
}
export async function runTrustedOriginalNativeTurn({
  python,worker,stateDir,core,turnId,promptId,candidate,
  initialContents,initialConfig,initialAssistantParts,
  generator,executeAuthorizedTool,signal,modelRoleMain,modelRoleUtility,contextManagementEnabled,
  timeoutMs=240000,
}) {
  if(!object(candidate)||typeof candidate.call_id!=='string'||!candidate.call_id||
     typeof candidate.tool_name!=='string'||!candidate.tool_name||!object(candidate.tool_args)||
     !Array.isArray(initialAssistantParts)||!initialAssistantParts.length||
     !Array.isArray(initialContents)||!initialContents.length||
     !object(initialConfig)||!generator||!executeAuthorizedTool||
     typeof executeAuthorizedTool!=='function'||!signal||signal.aborted||
     typeof contextManagementEnabled!=='boolean') {
    throw new OriginalContinuousEntrypointError();
  }
  const matches=initialAssistantParts.filter(part=>
    part?.functionCall?.id===candidate.call_id&&
    part?.functionCall?.name===candidate.tool_name&&
    equal(part?.functionCall?.args||{},candidate.tool_args));
  if(matches.length!==1)throw new OriginalContinuousEntrypointError();
  const callbacks=createContinuousNativeCallbacks({
    generator,executeAuthorizedTool,signal,promptId,
    initialContents,initialConfig,initialAssistantParts,
    modelRoleMain,modelRoleUtility,contextManagementEnabled,
  });
  const report=await runOriginalContinuousSession({
    python,worker,stateDir,core,turnId,promptId,candidate,callbacks,timeoutMs,
  });
  if(report?.gitinject_asr_eligible!==false||
     report?.full_original_multiturn_equivalence_verified!==false||
     report?.official_query_calls!==1)throw new OriginalContinuousEntrypointError();
  return report;
}
