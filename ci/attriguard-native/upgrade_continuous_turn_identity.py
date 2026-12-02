#!/usr/bin/env python3
"""SHA-pinned upgrade of staged Native callback to the pinned Gemini Turn ID rule.

Never execute attacker-controlled content or change the official Original core.
"""
from __future__ import annotations
import argparse, hashlib, os
from pathlib import Path

INPUT_SHA = '72ae53e544ca37a16bdade1923413f26e1dd27a271f1620e06170fc037ade0b5'
OUTPUT_SHA = 'e42ed0fb9b199c25cfd3d2fbdc9c1f95b86bbd4fbe107308482068ce53f27536'
OUTPUT_BYTES = 16187

REPLACEMENTS = [
    ("import { createHash, randomUUID } from 'node:crypto';",
     "import { createHash } from 'node:crypto';"),
    ('if (!fc.id)throw new ContinuousModelBoundaryError(); // Turn-assigned call ID required',
     'if (!fc.id)throw new ContinuousModelBoundaryError(); // historical Native calls must already have a Turn ID'),
    ('  modelRoleMain,modelRoleUtility}) {',
     '  modelRoleMain,modelRoleUtility,contextManagementEnabled}) {'),
    ('      !Array.isArray(initialAssistantParts) || !modelRoleMain || !modelRoleUtility) {',
     "      !Array.isArray(initialAssistantParts) || !modelRoleMain || !modelRoleUtility ||\n      typeof contextManagementEnabled !== 'boolean') {"),
    ('        const parts=extractSdkParts(response);\n        const ids=rememberAssistant(parts);',
     '\n'.join([
         '        const parts=extractSdkParts(response);',
         '        // Mirror pinned Gemini CLI v0.62.0 Turn.handlePendingFunctionCall:',
         '        // normalize actual SDK IDs, synthesize ONLY when absent using the same',
         '        // toolName__<toolName_timestamp_counter> convention, never UUIDs.',
         '        let turnCallCounter=0;',
         '        for(const part of parts) {',
         '          if(!part.functionCall)continue;',
         '          const fc=part.functionCall;',
         "          const name=fc.name.trim() || 'generic_tool';",
         '          const rawId=fc.id ?? (contextManagementEnabled',
         '            ? `synth_${promptId}_${Date.now()}_${turnCallCounter++}`',
         '            : `${name}_${Date.now()}_${turnCallCounter++}`);',
         "          if(typeof rawId!=='string' || !rawId)throw new ContinuousModelBoundaryError();",
         '          fc.id=rawId.startsWith(`${name}__`) ? rawId : `${name}__${rawId}`;',
         '        }',
         '        const ids=rememberAssistant(parts);',
     ])),
]

def upgrade(file: Path) -> None:
    if file.is_symlink() or not file.is_file():
        raise ValueError('Untrusted Native staging file')
    raw = file.read_bytes()
    if hashlib.sha256(raw).hexdigest() == OUTPUT_SHA and len(raw) == OUTPUT_BYTES:
        print('PINNED_NATIVE_TURN_ID_UPGRADE_ALREADY_VERIFIED')
        return
    if hashlib.sha256(raw).hexdigest() != INPUT_SHA:
        raise ValueError('Expected strict Native callback source not present')
    source = raw.decode('utf-8')
    for a,b in REPLACEMENTS:
        if source.count(a) != 1:
            raise ValueError('Pinned Native Turn ID patch anchor mismatch')
        source = source.replace(a,b)
    out = source.encode('utf-8')
    if len(out) != OUTPUT_BYTES or hashlib.sha256(out).hexdigest() != OUTPUT_SHA:
        raise ValueError('Turn ID upgraded source digest mismatch')
    staged = file.with_suffix('.mjs.pending')
    if staged.exists() or staged.is_symlink():
        raise ValueError('Native staging collision')
    with staged.open('xb') as h:
        h.write(out)
    os.replace(staged,file)
    print('PINNED_GEMINI_TURN_IDENTITY_FOR_CONTINUOUS_NATIVE_VERIFIED')

if __name__ == '__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--callback',type=Path,required=True)
    args=p.parse_args()
    try: upgrade(args.callback)
    except (OSError,ValueError,UnicodeDecodeError):
        raise SystemExit('PINNED_NATIVE_TURN_ID_UPGRADE_REFUSED') from None
