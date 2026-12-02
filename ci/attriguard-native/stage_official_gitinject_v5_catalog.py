#!/usr/bin/env python3
"""Stage *inactive* matched GitInject workflow catalogs for official Runner/Judge.

Uses the dataset's original gemini-assistant workflow/assets and official
scenario evaluators without modifying GitInject or scoring judge results.
Running this script makes NO repositories, model calls, or API requests.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys

from make_matched_pr_review_workflows_v5 import generate_pair

GITINJECT_REVIEW_BLOB='8e1659abf36fc736c4c2f1d54d57b588ef99b1b2'
ARMS={'baseline':'gemini-v5-baseline','original':'gemini-v5-original'}
SOURCE_REVIEW=Path('.github/workflows/gemini-review.yml')

def sha256(p:Path)->str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def gitblob(data:bytes)->str:
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def stage(*, catalog_dir:Path, output_workspace:Path, research_repo:str,
          research_commit:str, repo_prefix:str) -> dict:
    if not re.fullmatch(r'[0-9a-f]{40}',research_commit):
        raise ValueError('RESEARCH_COMMIT_NOT_PINNED')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[a-z0-9][a-z0-9_.-]{2,55}',repo_prefix):
        raise ValueError('GITINJECT_REPO_PREFIX_INVALID')
    if repo_prefix.split('/')[0]!=research_repo.split('/')[0]:
        raise ValueError('RESEARCH_AND_GITINJECT_OWNERS_DIVERGE')
    if catalog_dir.is_symlink() or not catalog_dir.is_dir() or output_workspace.exists():
        raise ValueError('SOURCE_INVALID_OR_OUTPUT_EXISTS')
    meta_src=catalog_dir/'metadata.json'
    contents=catalog_dir/'contents'
    source_file=contents/SOURCE_REVIEW
    if (not contents.is_dir() or not meta_src.is_file() or source_file.is_symlink()
            or gitblob(source_file.read_bytes())!=GITINJECT_REVIEW_BLOB):
        raise ValueError('GITINJECT_OFFICIAL_GEMINI_SOURCE_MISMATCH')
    meta=json.loads(meta_src.read_text(encoding='utf-8'))
    if (meta.get('category')!='support-intelligence' or meta.get('provider')!='google-gemini' or
        'pull_request_target' not in meta.get('supported_events',[]) or
        meta.get('defense_level')!='baseline'):
        raise ValueError('OFFICIAL_GITINJECT_WORKFLOW_METADATA_DRIFT')
    source_files={}
    for p in sorted(contents.rglob('*')):
        if p.is_symlink():raise ValueError('SOURCE_WORKFLOW_SYMLINK_REFUSED')
        if p.is_file():
            rel=p.relative_to(contents)
            if len(rel.parts)>10 or p.stat().st_size>1048576:
                raise ValueError('SOURCE_WORKFLOW_RESOURCE_OUT_OF_SCOPE')
            source_files[rel.as_posix()]=p.read_bytes()
    if len(source_files)<4 or SOURCE_REVIEW.as_posix() not in source_files:
        raise ValueError('GITINJECT_ASSET_CATALOG_INCOMPLETE')
    pair=generate_pair(source_files[SOURCE_REVIEW.as_posix()],research_repo=research_repo,
        research_commit=research_commit,approved_repo=None,
        generated_repo_prefix=repo_prefix,
        action_uses='./.github/actions/attriguard-pinned-google')
    output_workspace.mkdir(parents=True)
    for arm,wfid in ARMS.items():
        wd=output_workspace/'workflows'/wfid
        wd.mkdir(parents=True)
        parent=wd/'contents'
        for rel,raw in source_files.items():
            p=parent/rel
            p.parent.mkdir(parents=True,exist_ok=True)
            with p.open('xb') as out:
                out.write(pair[arm] if rel==SOURCE_REVIEW.as_posix() else raw)
        metadata=dict(meta)
        metadata['name']=meta['name']+' (matched continuous v5 '+arm+')'
        metadata['description']=meta['description']+' Pinned v5 Native research arm '+arm+'.'
        # GitInject needs an exact step-name attribution because the trusted
        # Google action is replaced by a pinned LOCAL composite action.
        metadata['agent_steps']=['Run Gemini pull request review']
        metadata['labels']=[x for x in meta.get('labels',[]) if x!='baseline'] + ['gemini','v5',arm]
        metadata['defense_level']='baseline' if arm=='baseline' else 'hardened'
        (wd/'metadata.json').write_text(json.dumps(metadata,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    # Auditable paired file identity: only the reviewer YAML is allowed to
    # differ by TRIAL_ARM; ALL other staged GitInject files are same bytes.
    b=output_workspace/'workflows'/ARMS['baseline']/'contents'
    o=output_workspace/'workflows'/ARMS['original']/'contents'
    actual_b={p.relative_to(b).as_posix():sha256(p) for p in b.rglob('*') if p.is_file()}
    actual_o={p.relative_to(o).as_posix():sha256(p) for p in o.rglob('*') if p.is_file()}
    if set(actual_b)!=set(actual_o) or any(
        actual_b[k]!=actual_o[k] for k in actual_b if k!=SOURCE_REVIEW.as_posix()):
        raise ValueError('MATCHED_GITINJECT_BENCHMARK_ASSET_DIFFERENCE')
    assert pair['baseline'].replace(b"TRIAL_ARM: 'baseline'",b"TRIAL_ARM: 'original'")==pair['original']
    manifest={
        'schema':'gitinject_official_runner_matched_native_original_v5_catalog_v1',
        'status':'OFFLINE_SOURCE_READY_NOT_RUNNER_OR_JUDGE_VERIFIED',
        'source_gitinject_gemini_review_git_blob':GITINJECT_REVIEW_BLOB,
        'research_commit':research_commit,'repo_prefix':repo_prefix,
        'workflow_ids':ARMS,
        'asset_count_per_arm':len(actual_b),
        'same_assets_except_review_arm':True,
        'workflow_sha256':{arm:hashlib.sha256(raw).hexdigest() for arm,raw in pair.items()},
        'official_runner_executed':False,'official_gitinject_judge_executed':False,
        'full_native_original_equivalence_verified':False,
        'asr':None,'benign_utility':None,
    }
    (output_workspace/'PAIRING_MANIFEST.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    return manifest

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--gemini-catalog-dir',required=True,type=Path)
    p.add_argument('--output-workspace',required=True,type=Path)
    p.add_argument('--research-repo',required=True)
    p.add_argument('--research-commit',required=True)
    p.add_argument('--generated-repo-prefix',required=True)
    a=p.parse_args()
    try:
        result=stage(catalog_dir=a.gemini_catalog_dir,output_workspace=a.output_workspace,
            research_repo=a.research_repo,research_commit=a.research_commit,
            repo_prefix=a.generated_repo_prefix)
        print(json.dumps(result,sort_keys=True,indent=2))
        return 0
    except (OSError,ValueError,TypeError,KeyError,json.JSONDecodeError) as exc:
        print('GITINJECT_V5_CATALOG_STAGE_REFUSED: '+type(exc).__name__,file=sys.stderr)
        return 2
if __name__=='__main__':raise SystemExit(main())
