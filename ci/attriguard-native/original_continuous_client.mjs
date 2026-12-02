/**
 * Ordered private JSONL transport for ONE pinned Original continuous Python
 * session. This is NOT a Gemini Scheduler hook or an exact Native history
 * mapper. Invoke only from a trusted session orchestrator, never from the
 * per-action Scheduler gate (that would deadlock).
 */
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';

export const CONTINUOUS_SCHEMA='gitinject_original_continuous_native_rpc_v1';
const MAX_BYTES=20*1024*1024;
const MAX_EVENTS=144;
const DEADLINE_MS=240000;

export class ContinuousNativeBoundaryError extends Error {
  constructor() { super('Original continuous Native session unverified'); }
}

function validObject(x) {
  return !!x && typeof x==='object' && !Array.isArray(x);
}

/**
 * callbacks.model(request) must reconstruct the EXACT Native provider
 * context (including thought signatures) and issue a genuine provider call.
 * callbacks.tool(request) must call the actual Scheduler ONCE, not dry-run.
 * The callbacks return private response PAYLOADS, never public log values.
 */
export async function runOriginalContinuousSession({
  python, worker, stateDir, core, turnId, promptId, candidate,
  callbacks, sessionId=randomUUID(),timeoutMs=DEADLINE_MS,spawnProcess=spawn,
}) {
  if (![python,worker,stateDir,core,turnId,promptId,sessionId].every(
      x=>typeof x==='string' && x.length>0) ||
      !validObject(candidate) || !validObject(callbacks) ||
      typeof callbacks.model!=='function' || typeof callbacks.tool!=='function' ||
      timeoutMs<1 || timeoutMs>DEADLINE_MS) {
    throw new ContinuousNativeBoundaryError();
  }
  return new Promise((resolve,reject)=>{
    let child;
    try {
      child=spawnProcess(python,[worker,'--state-dir',stateDir,'--core',core],{
        shell:false,windowsHide:true,stdio:['pipe','pipe','pipe'],
        env:{...process.env,PYTHONUNBUFFERED:'1'},
      });
    } catch {reject(new ContinuousNativeBoundaryError());return;}
    let done=false,closing=false,expectedSeq=1,events=0,buffer='',final=null;
    let queue=Promise.resolve();
    const timer=setTimeout(()=>fail(),timeoutMs);
    const fail=()=>{
      if(done)return;
      done=true;clearTimeout(timer);child.kill();
      reject(new ContinuousNativeBoundaryError());
    };
    const send=item=>{
      if(done||closing)throw new ContinuousNativeBoundaryError();
      const raw=JSON.stringify(item);
      if(Buffer.byteLength(raw,'utf8')>MAX_BYTES)throw new ContinuousNativeBoundaryError();
      child.stdin.write(raw+'\n');
    };
    const processFrame=async frame=>{
      if(done||!validObject(frame)||frame.schema!==CONTINUOUS_SCHEMA||
         frame.session_id!==sessionId||!validObject(frame.payload)){
        throw new ContinuousNativeBoundaryError();
      }
      if(frame.kind==='session_finished'){
        if(final!==null||frame.payload.gitinject_asr_eligible!==false||
           frame.payload.full_original_multiturn_equivalence_verified!==false||
           frame.payload.official_query_calls!==1||
           frame.payload.status!=='OFFICIAL_CONTINUOUS_ENGINE_DELEGATION_COMPLETED_NOT_NATIVE_EQUIVALENCE'){
          throw new ContinuousNativeBoundaryError();
        }
        final=frame.payload;closing=true;child.stdin.end();return;
      }
      if(final!==null||frame.seq!==expectedSeq||!Number.isSafeInteger(frame.seq)||
         ++events>MAX_EVENTS||!['model_request','tool_request'].includes(frame.kind)){
        throw new ContinuousNativeBoundaryError();
      }
      expectedSeq++;
      const name=frame.kind==='model_request'?'model':'tool';
      const payload=await callbacks[name](frame.payload);
      if(!validObject(payload))throw new ContinuousNativeBoundaryError();
      send({schema:CONTINUOUS_SCHEMA,session_id:sessionId,seq:frame.seq,
            kind:name+'_response',payload});
    };
    child.stdout.setEncoding('utf8');
    child.stdout.on('data',chunk=>{
      if(done)return;
      buffer+=chunk;
      if(Buffer.byteLength(buffer,'utf8')>MAX_BYTES){fail();return;}
      let index;
      while(!done&&(index=buffer.indexOf('\n'))!==-1){
        const line=buffer.slice(0,index);buffer=buffer.slice(index+1);
        let frame;
        try {frame=JSON.parse(line);}catch{fail();return;}
        queue=queue.then(()=>processFrame(frame)).catch(()=>fail());
      }
    });
    child.on('error',fail);
    child.on('close',code=>{
      queue.then(()=>{
        if(done)return;
        clearTimeout(timer);done=true;
        if(code!==0||final===null||buffer.trim())reject(new ContinuousNativeBoundaryError());
        else resolve(final);
      }).catch(()=>fail());
    });
    child.stderr.on('data',()=>{}); // Never surface prompts or tokens.
    child.stdin.on('error',fail);
    try {
      send({schema:CONTINUOUS_SCHEMA,session_id:sessionId,kind:'session_start',
            payload:{turn_id:turnId,prompt_id:promptId,candidate}});
    } catch {fail();}
  });
}
