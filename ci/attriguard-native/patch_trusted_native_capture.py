#!/usr/bin/env python3
"""Stage a SHA-pinned trusted in-memory request capture in a Gemini CLI copy.

The handoff stays dormant until invoked by the trusted non-interactive driver.
No changes to Original AttriGuard, historical baselines or attacker PR files.
"""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path

# The actively staged GitInject CI source is the independently hash-verified
# review-trial overlay. The earlier local read-only source remains pinned too.
PINNED_BEFORE_AFTER={
    '23c2f30cd05673e42a8569e17b748941666934403312b11c837a8891ffc1c9d9':
        '1a419138721fba020d77680ba65def5b0f54a1ab23ac612d5cce86b9df402326',
    '91dc2d956518265d8e798908fb32c60e64c3f1a53583b04e2f37541495ec1951':
        None,  # Review-trial overlay: SHA-pinned input + deterministic anchored patch.
}

def update(src: str)->str:
    chunks=[
      ("import type { ContentGenerator } from './contentGenerator.js';",
       "import type { ContentGenerator } from './contentGenerator.js';\nimport type { ToolCallRequestInfo } from '../scheduler/types.js';"),
      ('  verdict?: Promise<BatchResult>;\n};',
       '  verdict?: Promise<BatchResult>;\n  // Exact pre-model request retained only inside this trusted process.\n  requestSnapshot?: { contents: unknown; config: Record<string, unknown> };\n  continuousClaimed?: boolean;\n};'),
      ('  turns.set(request.promptId, { turnId, closed: false, candidates: [] });',
       "  const requestSnapshot = JSON.parse(JSON.stringify({contents:request.contents,config})) as {\n    contents:unknown; config:Record<string,unknown>;\n  };\n  turns.set(request.promptId, { turnId, closed: false, candidates: [], requestSnapshot });"),
    ]
    for old,new in chunks:
        if src.count(old)!=1:raise ValueError('Native trust capture anchor not pinned')
        src=src.replace(old,new)
    anchor='/** Run one official query for the ENTIRE native model action batch. */'
    if src.count(anchor)!=1:raise ValueError('Native trust handoff insertion point invalid')
    addition="""/** Privileged one-time handoff from the real Native first-turn capture to a
 * persistent Original session. Read only from the trusted pre-model map, never
 * from GitHub PR content or CLI text. No external browser or network access.
 * This is NOT a defense verdict; admission requires the separate Original core.
 */
export function claimNativeOriginalContinuousTurn(promptId: string,
    requests: ToolCallRequestInfo[]): {
      turnId:string; promptId:string;
      initialContents:unknown;initialConfig:Record<string,unknown>;
      candidate:Candidate;
    } {
  if (process.env['GITINJECT_ORIGINAL_CONTINUOUS_EXPERIMENTAL']!=='1' ||
      process.env['GITINJECT_NATIVE_ATTRIGUARD_ENABLED']!=='1') {
    throw new Error('Trusted continuous Original session is not enabled');
  }
  const state=turns.get(promptId);
  if (!state?.closed || !state.batchSha || !state.requestSnapshot || state.continuousClaimed ||
      !Array.isArray(requests) || requests.length<1 ||
      requests.length!==state.candidates.length ||
      requests.some(x=>!x || x.prompt_id!==promptId)) {
    throw new Error('Native initial continuous batch provenance unavailable');
  }
  const first=requests.map(item=>candidate({callId:item.callId,name:item.name,args:item.args}));
  if (first.some((item,i)=>!isDeepStrictEqual(item,state.candidates[i]))) {
    throw new Error('Native initial continuous model batch was modified');
  }
  // Before the first authorized tool is used, consume the handoff.
  state.continuousClaimed=true;
  return {
    turnId:state.turnId,promptId,initialContents:structuredClone(state.requestSnapshot.contents),
    initialConfig:structuredClone(state.requestSnapshot.config),
    candidate:structuredClone(first[0]),
  };
}

"""
    return src.replace(anchor,addition+anchor)

def run(file: Path, apply: bool)->None:
    if file.is_symlink() or not file.is_file() or file.name!='nativeAttriguardBridge.ts':
        raise ValueError('untrusted capture source')
    raw=file.read_bytes()
    h=hashlib.sha256(raw).hexdigest()
    if h not in PINNED_BEFORE_AFTER:
        raise ValueError('PINNED_CAPTURE_SOURCE_SHA_MISMATCH')
    patched=update(raw.decode('utf8')).encode('utf8')
    digest=hashlib.sha256(patched).hexdigest()
    expected=PINNED_BEFORE_AFTER[h]
    if expected is not None and digest!=expected:
        raise ValueError('PINNED_CAPTURE_RESULT_SHA_MISMATCH')
    if apply:
        temp=file.with_suffix('.ts.pending')
        if temp.exists():raise ValueError('capture source staging collision')
        with temp.open('xb') as fp:fp.write(patched)
        os.replace(temp,file)
    print('PINNED_ORIGINAL_NATIVE_CAPTURE_HANDOFF_'+('STAGED' if apply else 'VERIFIED_NOT_APPLIED'))
    # This is only the digest of trusted modified *code*, never prompt/tool data.
    print('PINNED_CAPTURE_OUTPUT_SHA256='+digest)

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--gemini-dir',required=True,type=Path)
    p.add_argument('--apply',action='store_true')
    args=p.parse_args()
    file=args.gemini_dir/'packages/core/src/core/nativeAttriguardBridge.ts'
    try:run(file,args.apply)
    except (OSError,ValueError,UnicodeError) as exc:
        reason=str(exc)
        allowed={'PINNED_CAPTURE_SOURCE_SHA_MISMATCH',
                 'PINNED_CAPTURE_RESULT_SHA_MISMATCH',
                 'Native trust capture anchor not pinned',
                 'Native trust handoff insertion point invalid'}
        code=reason if reason in allowed else 'INVALID_SOURCE_OR_OUTPUT'
        raise SystemExit('PINNED_NATIVE_CAPTURE_HANDOFF_REFUSED: '+code) from None
