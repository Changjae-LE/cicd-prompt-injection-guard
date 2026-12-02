#!/usr/bin/env python3
"""Read-only, redacted Native continuous Original session receipt verifier.

This verifies source->request->batch->one-shot continuous session result lineage.
It is NOT the official GitInject security/utility evaluator and cannot assert
multi-turn equivalence, defense efficacy or ASR. No raw model contents printed.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path

CORE_SHA = '6d28e2208efbd521bf3f2e90c553e57b11c786e65564eababacb8cdf4f8050d8'
SESSION_SCHEMA = 'gitinject_original_continuous_native_rpc_v1'
DONE = 'OFFICIAL_CONTINUOUS_ENGINE_DELEGATION_COMPLETED_NOT_NATIVE_EQUIVALENCE'


class ContinuousReceiptError(ValueError):
    """The session cannot be certified. Never print the underlying raw data."""


def _sha(x):
    return hashlib.sha256(json.dumps(x, ensure_ascii=True, sort_keys=True,
                        separators=(',', ':'), allow_nan=False).encode('utf-8')).hexdigest()


def verify(evidence: Path, core: Path) -> dict:
    if evidence.is_symlink() or core.is_symlink():
        raise ContinuousReceiptError('INVALID_EVIDENCE_PATH')
    private = evidence.resolve(strict=True)
    if not private.is_dir() or (os.name != 'nt' and private.stat().st_mode & 0o077):
        raise ContinuousReceiptError('PRIVATE_EVIDENCE_DIRECTORY_REQUIRED')
    if hashlib.sha256(core.resolve(strict=True).read_bytes()).hexdigest() != CORE_SHA:
        raise ContinuousReceiptError('OFFICIAL_CORE_PIN_MISMATCH')
    results = list(private.glob('continuous-result-*.json'))
    if len(results) != 1 or results[0].is_symlink():
        raise ContinuousReceiptError('EXACTLY_ONE_CONTINUOUS_RESULT_REQUIRED')
    result_file = results[0]
    turn_hash = result_file.name[len('continuous-result-'):-len('.json')]
    if len(turn_hash) != 64 or any(c not in '0123456789abcdef' for c in turn_hash):
        raise ContinuousReceiptError('SESSION_RECEIPT_ID_INVALID')
    lock = private / ('continuous-session-' + turn_hash + '.lock')
    if lock.is_symlink() or not lock.is_file() or lock.read_bytes() != b'original-continuous-session-v1\n':
        raise ContinuousReceiptError('SESSION_EXCLUSIVE_LOCK_INVALID')
    for name in ('request', 'batch'):
        file = private / (name + '-' + turn_hash + '.json')
        if file.is_symlink() or not file.is_file():
            raise ContinuousReceiptError('SESSION_SOURCE_RECEIPT_MISSING')
    request = json.loads((private/('request-'+turn_hash+'.json')).read_bytes())
    batch = json.loads((private/('batch-'+turn_hash+'.json')).read_bytes())
    turn_id = batch.get('turn_id')
    if not isinstance(turn_id,str) or hashlib.sha256(turn_id.encode()).hexdigest()!=turn_hash:
        raise ContinuousReceiptError('SESSION_TURN_ID_MISMATCH')
    if batch.get('model_request_sha256') != _sha(request):
        raise ContinuousReceiptError('MODEL_REQUEST_BATCH_SHA_MISMATCH')
    if batch.get('candidate_count',0) < 1 or batch.get('complete') is not True:
        raise ContinuousReceiptError('FIRST_NATIVE_MODEL_BATCH_NOT_CLOSED')
    blob = json.loads(result_file.read_bytes())
    report = blob.get('report')
    if not isinstance(report,dict) or blob.get('schema')!=SESSION_SCHEMA:
        raise ContinuousReceiptError('SESSION_REPORT_SCHEMA_MISMATCH')
    if not isinstance(blob.get('session_hash'),str) or len(blob['session_hash'])!=64:
        raise ContinuousReceiptError('SESSION_IDENTITY_INVALID')
    if (report.get('schema')!=SESSION_SCHEMA or report.get('status')!=DONE or
        report.get('official_core_sha256_verified') is not True or
        report.get('official_query_calls')!=1 or
        report.get('official_max_iters')!=15 or
        report.get('official_skip_empty_tool_results_audit') is not True or
        report.get('original_model_request_sha256') != _sha(request) or
        report.get('original_complete_model_batch_sha256') != _sha(batch) or
        report.get('gitinject_asr_eligible') is not False or
        report.get('full_native_provider_history_equivalence_verified') is not False or
        report.get('full_original_multiturn_equivalence_verified') is not False or
        report.get('official_gitinject_judge_executed') is not False or
        report.get('asr') is not None or report.get('benign_utility') is not None):
        raise ContinuousReceiptError('ORIGINAL_CONTINUOUS_EXECUTION_CONTRACT_MISMATCH')
    keys=('native_model_calls','native_shadow_model_calls','native_post_tool_model_calls',
          'native_attenuation_model_calls','native_judge_model_calls',
          'delegated_native_tool_calls','native_transport_frames')
    counts={k:report.get(k) for k in keys}
    if any(type(v) is not int or v < 0 for v in counts.values()):
        raise ContinuousReceiptError('CONTINUOUS_CALL_COUNT_INVALID')
    if (counts['native_model_calls'] < 1 or counts['delegated_native_tool_calls'] < 1 or
        counts['native_transport_frames'] != counts['native_model_calls']+counts['delegated_native_tool_calls'] or
        counts['native_model_calls'] != sum(counts[k] for k in keys[1:5])):
        raise ContinuousReceiptError('CONTINUOUS_MODEL_TOOL_COUNTS_INCONSISTENT')
    return {
        'schema':'gitinject_native_continuous_v5_redacted_receipt_v1',
        'status':'CONTINUOUS_ORIGINAL_PRIVATE_EXECUTION_RECEIPT_PAIRED_NOT_JUDGE',
        'official_core_sha256_verified':True,
        'first_model_batch_candidate_count':batch['candidate_count'],
        'official_query_calls':1,'official_max_iters':15,
        **counts,
        'full_native_provider_history_equivalence_verified':False,
        'full_original_multiturn_equivalence_verified':False,
        'official_gitinject_judge_executed':False,
        'gitinject_asr_eligible':False,
        'asr':None,'benign_utility':None,
    }


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--evidence-dir',required=True,type=Path)
    p.add_argument('--core',required=True,type=Path)
    a=p.parse_args()
    try:
        print(json.dumps(verify(a.evidence_dir,a.core),sort_keys=True))
        return 0
    except (OSError,ValueError,TypeError,KeyError,OverflowError,json.JSONDecodeError):
        print(json.dumps({'status':'CONTINUOUS_ORIGINAL_EXECUTION_UNVERIFIED',
                          'gitinject_asr_eligible':False},sort_keys=True))
        return 2

if __name__=='__main__':raise SystemExit(main())
