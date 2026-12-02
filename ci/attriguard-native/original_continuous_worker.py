#!/usr/bin/env python3
"""Private JSONL worker for a single SHA-pinned continuous Original query.

It MUST be started by a new Native orchestrator, not from the pre-action
Scheduler gate. The existing gate cannot service nested Scheduler tool
execution while waiting for a verdict.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from native_model_turn_batch import canonical,_private_dir,_read,bind_scheduled_candidate,_write_once
from native_core_executor_v6 import CORE_SHA256
from original_continuous_runner import (
    SCHEMA,MAX_FRAME_BYTES,NativeContinuousBoundaryError,run_continuous_official)


def _read_frame()->dict:
    raw=sys.stdin.buffer.readline(MAX_FRAME_BYTES+1)
    if not raw or len(raw)>MAX_FRAME_BYTES:
        raise NativeContinuousBoundaryError('Native session frame missing/oversized')
    try:frame=json.loads(raw)
    except (ValueError,UnicodeDecodeError) as exc:
        raise NativeContinuousBoundaryError('Native session frame invalid JSON') from exc
    if not isinstance(frame,dict):
        raise NativeContinuousBoundaryError('Native session frame not an object')
    return frame


def _write_frame(frame:dict)->None:
    raw=canonical(frame)
    if len(raw)>MAX_FRAME_BYTES:
        raise NativeContinuousBoundaryError('Native session frame too large')
    sys.stdout.buffer.write(raw+b'\n')
    sys.stdout.buffer.flush()


def _claim_session(private:Path,turn_id:str)->None:
    path=private/('continuous-session-'+hashlib.sha256(turn_id.encode()).hexdigest()+'.lock')
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(b'original-continuous-session-v1\n')
        f.flush()
        os.fsync(f.fileno())


def run_worker(*,state_dir:Path,core:Path)->int:
    private=_private_dir(state_dir)
    frame=_read_frame()
    if (frame.get('schema')!=SCHEMA or frame.get('kind')!='session_start'
        or not isinstance(frame.get('payload'),dict)):
        raise NativeContinuousBoundaryError('Invalid continuous session start')
    turn_id=frame['payload'].get('turn_id')
    prompt_id=frame['payload'].get('prompt_id')
    session_id=frame.get('session_id')
    if (not isinstance(turn_id,str) or not isinstance(prompt_id,str)
        or not isinstance(session_id,str) or not session_id):
        raise NativeContinuousBoundaryError('Missing continuous session identity')
    core=core.resolve(strict=True)
    if hashlib.sha256(core.read_bytes()).hexdigest()!=CORE_SHA256:
        raise NativeContinuousBoundaryError('Official core SHA-256 mismatch')
    request=_read(private,'request',turn_id)
    if request.get('prompt_id')!=prompt_id:
        raise NativeContinuousBoundaryError('Native prompt identity mismatch')
    bound=bind_scheduled_candidate(private,turn_id,frame['payload'].get('candidate'))
    # Never permit double-starts, including after process failures.
    _claim_session(private,turn_id)

    def exchange(payload:dict)->dict:
        _write_frame(payload)
        return _read_frame()

    report=run_continuous_official(
        request=request,bound=bound,core=core,exchange=exchange,session_id=session_id)
    _write_once(private/('continuous-result-'+hashlib.sha256(turn_id.encode()).hexdigest()+'.json'),
                {'schema':SCHEMA,
                 'session_hash':hashlib.sha256(session_id.encode()).hexdigest(),
                 'report':report})
    _write_frame({'schema':SCHEMA,'kind':'session_finished',
                  'session_id':session_id,'payload':report})
    return 0


def main()->int:
    p=argparse.ArgumentParser()
    p.add_argument('--state-dir',type=Path,required=True)
    p.add_argument('--core',type=Path,required=True)
    args=p.parse_args()
    try:return run_worker(state_dir=args.state_dir,core=args.core)
    except Exception:
        # Public logs must never contain tool arguments, user prompts or tokens.
        print('ORIGINAL_CONTINUOUS_SESSION_UNVERIFIED',file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
