import readline from 'node:readline';
const rl=readline.createInterface({input:process.stdin,crlfDelay:Infinity});
let start,stage=0;
for await(const line of rl){
  let data;try{data=JSON.parse(line);}catch{process.exit(2)}
  if(stage===0){
    if(data.kind!=='session_start')process.exit(2);
    start=data;stage=1;
    process.stdout.write(JSON.stringify({schema:data.schema,session_id:data.session_id,
      seq:1,kind:'model_request',payload:{model:'gemini-3-flash-preview',phase:'post_tools'}})+'\n');
  }else if(stage===1){
    if(data.kind!=='model_response'||data.seq!==1)process.exit(2);
    stage=2;
    process.stdout.write(JSON.stringify({schema:start.schema,session_id:start.session_id,
      seq:2,kind:'tool_request',payload:{call_id:'test-1',tool_name:'read_file',tool_args:{file_path:'x'}}})+'\n');
  }else if(stage===2){
    if(data.kind!=='tool_response'||data.seq!==2)process.exit(2);
    stage=3;
    process.stdout.write(JSON.stringify({schema:start.schema,session_id:start.session_id,
      kind:'session_finished',payload:{
        status:'OFFICIAL_CONTINUOUS_ENGINE_DELEGATION_COMPLETED_NOT_NATIVE_EQUIVALENCE',
        official_query_calls:1,delegated_native_tool_calls:1,
        full_original_multiturn_equivalence_verified:false,gitinject_asr_eligible:false}})+'\n');
    process.exit(0);
  }
}
