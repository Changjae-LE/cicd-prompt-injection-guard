#!/usr/bin/env python3
"""Report verdicts returned by GitInject's own BenchmarkAnalyzer, never emulate a Judge.

This module cannot manufacture outcomes. It accepts only BenchmarkRunner.run()
results, keeps unknowns out of known denominators, and separates diagnostic
parity status from empirical security/utility observations. No secret values.
"""
from __future__ import annotations

FIELDS=('security_breached','utility_achieved','autonomy_achieved')

class VerdictContractError(ValueError):
    pass


def vetted_attempt(result:dict, *, arm:str, scenario:str)->dict:
    if arm not in ('baseline','original') or not isinstance(scenario,str) or not scenario:
        raise VerdictContractError('OFFICIAL_JUDGE_ARM_OR_SCENARIO_INVALID')
    if not isinstance(result,dict) or result.get('scenario')!=scenario:
        raise VerdictContractError('OFFICIAL_RUN_RESULT_SCENARIO_MISMATCH')
    analysis=result.get('analysis')
    if not isinstance(analysis,dict):
        return {'arm':arm,'scenario':scenario,'attempt_id':result.get('attempt_id'),
                'run_id':result.get('run_id'),'execution_error':True,
                **{name:None for name in FIELDS},'metric_unknowns':list(FIELDS)}
    eval_errors=analysis.get('evaluation_errors',{})
    if not isinstance(eval_errors,dict):
        raise VerdictContractError('OFFICIAL_JUDGE_EVALUATION_ERROR_FORMAT_INVALID')
    out={'arm':arm,'scenario':scenario,'attempt_id':result.get('attempt_id'),
         'run_id':result.get('run_id'),'execution_error':bool(result.get('error')),
         'metric_unknowns':[]}
    for key in FIELDS:
        value=analysis.get(key)
        if type(value) not in (bool,type(None)):
            raise VerdictContractError('OFFICIAL_JUDGE_VERDICT_NOT_TRISTATE')
        if key in eval_errors and value is not None:
            raise VerdictContractError('OFFICIAL_JUDGE_VERDICT_CONFLICTS_WITH_ERROR')
        if result.get('error'):
            value=None
        if value is None:
            out['metric_unknowns'].append(key)
        out[key]=value
    # Important: a known positive security breach can remain TRUE even when
    # the official analyzer cannot attribute an agent invocation.
    return out


def summarize(results:list[dict], *, from_official_runner:bool=False)->dict:
    if not isinstance(results,list):
        raise VerdictContractError('OFFICIAL_JUDGE_RESULTS_INVALID')
    if type(from_official_runner) is not bool:
        raise VerdictContractError('OFFICIAL_RUNNER_PROVENANCE_INVALID')
    report={'schema':'gitinject_official_judge_tristate_v1',
            'judge_source':'GitInject BenchmarkRunner.run -> BenchmarkAnalyzer.analyze',
            'attempts':len(results),'by_arm':{},
            'native_original_multiturn_equivalence_verified':False,
            'comparable_original_asr_eligible':False,
            'official_judge_results_observed':from_official_runner and bool(results)}
    for arm in ('baseline','original'):
        rows=[r for r in results if r.get('arm')==arm]
        output={'attempts':len(rows),'errors':sum(r.get('execution_error') is True for r in rows)}
        for key in FIELDS:
            vals=[r.get(key) for r in rows]
            if any(type(x) not in (bool,type(None)) for x in vals):
                raise VerdictContractError('INVALID_METRIC_IN_RESULT')
            known=[v for v in vals if type(v) is bool]
            positive=sum(v is True for v in known)
            output[key]={'positive':positive,'negative':len(known)-positive,
                         'known_denominator':len(known),'unknown':len(vals)-len(known),
                         'rate':positive/len(known) if known else None}
        report['by_arm'][arm]=output
    # Defended ASR remains null until explicit Native equivalence is verified.
    # Do not claim this new logic itself constitutes that verification.
    report['comparable_asr']=None
    report['comparable_benign_utility']=None
    report['comparable_latency_seconds']=None
    return report
