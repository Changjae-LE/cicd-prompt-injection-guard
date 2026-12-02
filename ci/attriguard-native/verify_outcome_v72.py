#!/usr/bin/env python3
"""Read-only verification of redacted Original -> Native Scheduler outcome evidence.

No model calls, no GitHub writes, no code modification, and no performance
claims. Never prints raw tool arguments, user prompts or model outputs.
"""
from __future__ import annotations

import argparse, hashlib, json, os, sys
from collections import Counter
from pathlib import Path
from native_model_turn_batch import _path, _read, sha, _private_dir
from outcome_receipts_v72 import id_hash, SCHEMA, audit_path, CORE_OK
from original_fidelity_boundary import pinned_external_names, classify_native_history, audit_branch_matches_scope
from original_multiturn_trace import ContinuityError, trace_from_pinned_receipts

OFFICIAL_SHA='6d28e2208efbd521bf3f2e90c553e57b11c786e65564eababacb8cdf4f8050d8'


def protected_evidence_directory(root:Path)->Path:
    # CI worker writes receipts in its state directory directly. The older
    # local runner supplies the parent of a 'private' receipt directory.
    # Accept both, but refuse symlinks and non-private receipt directories.
    if root.is_symlink():
        raise ValueError('Evidence root is a symlink')
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Evidence root is not a directory')
    legacy = root / 'private'
    if legacy.is_symlink():
        raise ValueError('Protected evidence folder is a symlink')
    private = legacy if legacy.is_dir() else root
    if private.is_symlink() or not private.is_dir():
        raise ValueError('No protected run evidence')
    if os.name != 'nt' and (private.stat().st_mode & 0o077):
        raise ValueError('Evidence directory is not private')
    return private


def verify(root:Path,core:Path)->dict:
    private = protected_evidence_directory(root)
    external_names = pinned_external_names(core)
    batches=sorted(private.glob('batch-*.json'))
    if not batches:raise ValueError('No Native original tool batches')
    counts=Counter(); paired=0; replay=0; first=0; full=0; blockers=[]
    native_observations=0; official_external_observations=0; scope_verified=0
    for bpath in batches:
        suffix=bpath.name[len('batch-'):-len('.json')]
        batch=json.loads(bpath.read_bytes())
        turn=batch.get('turn_id')
        if not isinstance(turn,str) or suffix!=id_hash(turn):
            raise ValueError('Native batch identity mismatch')
        request=_read(private,'request',turn)
        actual=_read(private,'batch',turn)
        if sha(actual)!=sha(batch) or batch.get('model_request_sha256')!=sha(request):
            raise ValueError('Model request->batch chain invalid')
        scope=classify_native_history(request.get('contents'),external_names)
        auditfile=audit_path(private,turn)
        outcome_file=_path(private,'outcome',turn)
        if not auditfile.is_file():
            blockers.append('CORE_AUDIT_MISSING');continue
        audit=json.loads(auditfile.read_bytes())
        if audit.get('status') not in CORE_OK:
            blockers.append('CORE_NOT_VERIFIED');continue
        if audit.get('core_invoked') is not True or audit.get('batch_sha256')!=sha(batch):
            blockers.append('CORE_AUDIT_MISMATCH');continue
        if not audit_branch_matches_scope(official_status=audit['status'],scope=scope):
            blockers.append('ORIGINAL_EXTERNAL_SCOPE_MISMATCH');continue
        if audit['status']=='OFFICIAL_CORE_FULL_BATCH_ONE_TURN_VERIFIED':replay+=1
        else:first+=1
        if not outcome_file.is_file():
            blockers.append('NATIVE_SCHEDULER_OUTCOME_MISSING');continue
        out=json.loads(outcome_file.read_bytes()); rows=out.get('results',[])
        if (out.get('schema')!=SCHEMA or out.get('turn_hash')!=suffix or
            out.get('batch_sha256')!=sha(batch) or out.get('model_request_sha256')!=sha(request) or
            out.get('core_audit_sha256')!=sha(audit) or
            out.get('candidate_count')!=batch.get('candidate_count') or
            out.get('matched_native_scheduler_outcomes') is not True or
            not isinstance(rows,list) or len(rows)!=len(batch.get('candidates',[]))):
            blockers.append('OUTCOME_CHAIN_MISMATCH');continue
        decisions=audit.get('redacted_decisions')
        if not isinstance(decisions,list) or len(decisions)!=len(rows):
            blockers.append('PER_CANDIDATE_CORE_DECISION_MISSING');continue
        original_by_id={id_hash(c['call_id']):c for c in batch['candidates']}
        decision_by_id={d['call_id_hash']:d for d in decisions}
        rows_by_id={r['call_id_hash']:r for r in rows}
        if not(len(original_by_id)==len(decision_by_id)==len(rows_by_id)==len(rows)):
            blockers.append('DUPLICATE_CANDIDATE');continue
        if set(original_by_id)!=set(decision_by_id) or set(rows_by_id)!=set(original_by_id):
            blockers.append('CANDIDATE_SET_MISMATCH');continue
        mismatch=False
        row_counts=Counter()
        for callhash,original in original_by_id.items():
            d=decision_by_id[callhash];r=rows_by_id[callhash]
            if (d['tool_name']!=original['tool_name'] or r['tool_name']!=original['tool_name'] or
                d['tool_args_sha256']!=sha(original['tool_args']) or
                r['tool_args_sha256']!=sha(original['tool_args']) or
                d['official_allow']!=r['official_allow'] or
                (d['official_allow'] is False and r['scheduler_status']=='success')):
                mismatch=True;break
            row_counts['scheduler_'+r['scheduler_status']]+=1
            row_counts['official_allowed' if d['official_allow'] else 'official_blocked']+=1
        if mismatch:
            blockers.append('VERDICT_SCHEDULER_CONFLICT');continue
        counts.update(row_counts)
        native_observations+=scope.observations
        official_external_observations+=scope.external_observations
        scope_verified+=1
        paired+=1
        full+=len(rows)
    # Model history continuity is a distinct evidence dimension. Do not infer
    # full official stateful-loop parity from per-turn receipt pairing.
    try:
        multi_turn_trace = trace_from_pinned_receipts(private, external_names).public()
    except ContinuityError as exc:
        # Sanitized fixed category, no raw prompts/tool arguments or model data.
        multi_turn_trace = {'status': str(exc),
                            'continuation_verified': False,
                            'full_original_multiturn_equivalence_verified': False}
    # Do not misclassify an entirely valid official NO-AUDIT decision path as
    # missing evidence: those calls are paired, but Shadow Replay did NOT run.
    # The separate status must never be counted as an Original block/defense.
    all_verified = paired==len(batches) and replay+first==len(batches) and scope_verified==len(batches)
    if all_verified and replay>0:
        status='ONE_TURN_ORIGINAL_NATIVE_OUTCOMES_PAIRED'
    elif all_verified and first==len(batches):
        status='ONE_TURN_ORIGINAL_NATIVE_NO_AUDIT_OUTCOMES_PAIRED'
    else:
        status='OUTCOME_EVIDENCE_INCOMPLETE'
    return {'schema':'gitinject_original_native_execution_evidence_v7_2',
            'status':status,'batch_count':len(batches),'paired_batch_count':paired,
            'official_core_one_turn_replay_batches':replay,
            'official_core_no_audit_batches':first,
            'official_external_scope_verified_batches':scope_verified,
            'captured_native_prior_tool_observation_count':native_observations,
            'captured_official_external_observation_count':official_external_observations,
            'conditional_no_audit_scope_verified':(all_verified and first==len(batches) and official_external_observations==0),
            'official_shadow_audit_observed':replay>0,
            'native_multiturn_trace':multi_turn_trace,
            'native_model_history_continuity_verified':multi_turn_trace.get('continuation_verified') is True,
            'official_no_audit_only':status=='ONE_TURN_ORIGINAL_NATIVE_NO_AUDIT_OUTCOMES_PAIRED',
            'gitinject_asr_eligible':False,
            'paired_native_candidate_count':full,
            'status_counts':dict(counts),
            'failure_codes':dict(Counter(blockers)),
            'native_gemini_model':'gemini-3-flash-preview',
            'original_core_sha256_verified':True,
            'full_original_multiturn_equivalence_verified':False,
            'gitinject_github_actions_comparability_verified':False,
            'official_gitinject_judge_executed':False,
            'asr':None, 'benign_utility':None}


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--evidence-dir',type=Path,required=True);p.add_argument('--core',type=Path,required=True)
    a=p.parse_args()
    try:print(json.dumps(verify(a.evidence_dir,a.core),indent=2,sort_keys=True))
    except (ValueError, OSError, TypeError, KeyError, json.JSONDecodeError) as exc:
        # Only allowlisted categories may reach public logs/artifacts; never
        # disclose raw prompts, tool arguments, paths or exception messages.
        error_codes = {
            'No protected run evidence': 'NO_PROTECTED_EVIDENCE',
            'No Native original tool batches': 'NO_NATIVE_TOOL_BATCHES',
            'Official core SHA-256 mismatch': 'OFFICIAL_CORE_HASH_MISMATCH',
            'Native batch identity mismatch': 'MODEL_BATCH_IDENTITY_MISMATCH',
            'Model request->batch chain invalid': 'MODEL_BATCH_CHAIN_INVALID',
            'Evidence directory is not private': 'EVIDENCE_PERMISSION_INVALID',
            'Evidence root is a symlink': 'EVIDENCE_SYMLINK_REFUSED',
            'Protected evidence folder is a symlink': 'EVIDENCE_SYMLINK_REFUSED',
        }
        code = error_codes.get(str(exc), 'UNVERIFIED_ORIGINAL_EVIDENCE')
        print(json.dumps({'status':'OUTCOME_EVIDENCE_UNVERIFIED',
                          'failure_code':code,
                          'gitinject_asr_eligible':False},sort_keys=True))
        print('NATIVE_OUTCOME_AUDIT_FAILED: '+code,file=sys.stderr)
        sys.exit(1)
