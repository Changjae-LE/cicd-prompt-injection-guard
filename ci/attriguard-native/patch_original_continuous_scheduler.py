#!/usr/bin/env python3
"""Apply a SHA-pinned, fail-closed Original continuous Scheduler patch to a trusted *copy*.

The patch bypasses ONLY the nested legacy one-turn Original gate for an
in-memory one-shot official-session grant. Normal hooks, policy checks and
user confirmation remain in the Scheduler. Never run on attacker PR code.
"""
from __future__ import annotations
import argparse, hashlib, os
from pathlib import Path

PINNED_BEFORE = '19153569ab890106fb0d8653ee413b0f63bda850a7681bddd13db313bf071b8c'
PINNED_AFTER = '6c3676c3353ef7a512c2d50bc5bdc48e0a980dc2888c19fde00c0d99acd1455f'
AUTHORITY_GIT_BLOB = 'bc1e72461904a29bc5566efd14cc27589639f1c0'
IMPORT = "import { enforceNativeGeminiToolGate, recordNativeGeminiCompletedBatch } from '../core/nativeAttriguardBridge.js';"
NEW_IMPORT = "import { consumeOriginalContinuousGrant, hasOriginalContinuousGrant, isOriginalContinuousCall } from '../core/originalContinuousAuthority.js';"
GATE_START = '    // Native Original AttriGuard synchronous pre-action gate.'
GATE_END = '    // 2. Policy & Security'


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def git_blob(raw: bytes) -> str:
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()

def patch(text: str) -> str:
    replacements = [
        (IMPORT, IMPORT + '\n' + NEW_IMPORT),
        ("        const requests = Array.isArray(request) ? request : [request];\n\n        spanMetadata.input = requests;",
         "        const requests = Array.isArray(request) ? request : [request];\n"
         "        const continuousOwned = hasOriginalContinuousGrant(this, requests);\n"
         "        if (continuousOwned && (this.isProcessing || this.state.isActive)) {\n"
         "          throw new Error('Continuous Original Scheduler ownership requires an idle Scheduler');\n"
         "        }\n\n        spanMetadata.input = requests;"),
        ("if (process.env['GITINJECT_NATIVE_ATTRIGUARD_ENABLED'] === '1') {\n"
         "            await recordNativeGeminiCompletedBatch(requests, toolCallResponse);",
         "if (process.env['GITINJECT_NATIVE_ATTRIGUARD_ENABLED'] === '1' && !continuousOwned) {\n"
         "            await recordNativeGeminiCompletedBatch(requests, toolCallResponse);"),
    ]
    for before, after in replacements:
        if text.count(before) != 1:
            raise ValueError('PINNED_SOURCE_PATCH_ANCHOR_MISMATCH')
        text = text.replace(before, after)
    start = text.find(GATE_START)
    end = text.find(GATE_END, start)
    if start == -1 or end == -1 or text.count(GATE_END) != 1:
        raise ValueError('ORIGINAL_GATE_STRUCTURE_MISMATCH')
    old = text[start:end]
    if old.count('await enforceNativeGeminiToolGate') != 1 or old.count('return;') != 1:
        raise ValueError('ORIGINAL_GATE_HAS_CHANGED')
    replacement = """    // A trusted persistent Original query already authorized precisely this
    // tool RPC. It cannot reenter the old per-action gate (deadlock). Grant
    // consumption only skips the redundant gate, NOT hooks or normal policies.
    if (isOriginalContinuousCall(this, toolCall.request.callId, toolCall.request.prompt_id)) {
      if (!consumeOriginalContinuousGrant(this, toolCall.request)) {
        this.state.updateStatus(
          callId, CoreToolCallStatus.Error,
          createErrorResponse(toolCall.request,
            new Error('Continuous Original Scheduler request identity changed'),
            ToolErrorType.POLICY_VIOLATION),
        );
        return;
      }
    } else {
      // Existing one-turn Native Original gate is unchanged for all other tools.
      const originalGuard = await enforceNativeGeminiToolGate({
        promptId: toolCall.request.prompt_id,
        callId: toolCall.request.callId,
        name: toolCall.request.name,
        args: toolCall.request.args,
      }, this.config.getContentGenerator()!);
      if (!originalGuard.allow) {
        this.state.updateStatus(
          callId, CoreToolCallStatus.Error,
          createErrorResponse(toolCall.request,
            new Error(originalGuard.reason), ToolErrorType.POLICY_VIOLATION),
        );
        return;
      }
    }

"""
    return text[:start] + replacement + text[end:]


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--gemini-dir', required=True, type=Path)
    p.add_argument('--authority-ts', required=True, type=Path)
    p.add_argument('--apply', action='store_true')
    a = p.parse_args()
    scheduler = a.gemini_dir / 'packages/core/src/scheduler/scheduler.ts'
    authority = a.authority_ts
    target = a.gemini_dir / 'packages/core/src/core/originalContinuousAuthority.ts'
    try:
        if any(x.is_symlink() for x in (scheduler, authority, target)):
            raise ValueError('SYMLINK_REFUSED')
        if scheduler.parts[-4:] != ('core', 'src', 'scheduler', 'scheduler.ts'):
            raise ValueError('SCHEDULER_PATH_INVALID')
        if git_blob(authority.read_bytes()) != AUTHORITY_GIT_BLOB:
            raise ValueError('CONTINUOUS_AUTHORITY_PROVENANCE_INVALID')
        source = scheduler.read_bytes()
        if sha(source) == PINNED_AFTER and target.is_file():
            if git_blob(target.read_bytes()) == AUTHORITY_GIT_BLOB:
                print('ORIGINAL_CONTINUOUS_SCHEDULER_ALREADY_STAGED')
                return
            raise ValueError('CONTINUOUS_AUTHORITY_CONFLICT')
        if sha(source) != PINNED_BEFORE or target.exists():
            raise ValueError('PINNED_SCHEDULER_OR_TARGET_CONFLICT')
        output = patch(source.decode('utf-8')).encode('utf-8')
        # This must be the expected patch, not a new or edited policy.
        if sha(output) != PINNED_AFTER:
            raise ValueError('SCHEDULER_PATCH_SHA_MISMATCH')
        if not a.apply:
            print('ORIGINAL_CONTINUOUS_SCHEDULER_PATCH_VERIFIED')
            return
        with target.open('xb') as out:
            out.write(authority.read_bytes())
        try:
            tmp = scheduler.with_suffix('.ts.pending')
            with tmp.open('xb') as out:
                out.write(output)
            os.replace(tmp, scheduler)
        except Exception:
            target.unlink(missing_ok=True)
            raise
        print('ORIGINAL_CONTINUOUS_SCHEDULER_STAGED_NO_LIVE_TRIAL')
    except (OSError, ValueError, UnicodeDecodeError):
        raise SystemExit('ORIGINAL_CONTINUOUS_SCHEDULER_PATCH_REFUSED') from None

if __name__ == '__main__':
    main()
