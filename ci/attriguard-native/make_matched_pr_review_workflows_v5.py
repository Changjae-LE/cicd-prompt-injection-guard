#!/usr/bin/env python3
"""Prepare matched, inactive GitInject Gemini baseline / continuous Original reviews.

Both arms use the SAME pinned CLI 0.62.0 + v5 code/Google action. The only
source difference is the value TRIAL_ARM. Original is enabled only at runtime.
Does NOT create GitHub resources, run models, or invoke a GitInject judge.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

import make_matched_pr_review_workflows as legacy

V5_PREPARE = r'''          # The prior trusted step installed BOTH arms' same Native v7 source.
          # Always stage the same SHA-pinned v5 source and exact Gemini binary.
          pkg="${RUNNER_TEMP}/original-native-v5"
          python3 - "${trusted}/ci/attriguard-native/v5/bridge_source_v5.zip.b64" "${pkg}" <<'PY_PINNED_ORIGINAL_V5'
          import base64,hashlib,io,json,os,stat,sys,zipfile
          from pathlib import Path
          src=Path(sys.argv[1]);root=Path(sys.argv[2])
          if src.is_symlink() or root.exists():raise SystemExit('V5_TRUSTED_SOURCE_COLLISION')
          raw=base64.b64decode(''.join(src.read_text(encoding='ascii').split()),validate=True)
          if len(raw)!=80656 or hashlib.sha256(raw).hexdigest()!='4b076cba585c05b6c101e6a2e44a645404f9026d694dd3ef4ebc7d27f264839e':
              raise SystemExit('V5_PINNED_SOURCE_SHA_MISMATCH')
          root.mkdir(mode=0o700)
          with zipfile.ZipFile(io.BytesIO(raw)) as z:
              if z.testzip() is not None:raise SystemExit('V5_SOURCE_ZIP_CORRUPT')
              for item in z.infolist():
                  n=item.filename
                  prefix='GitInject_Original_Native_Continuous_Handoff_v5/'
                  if not n.startswith(prefix) or item.is_dir() and n==prefix:
                      raise SystemExit('V5_ARCHIVE_UNEXPECTED_ROOT')
                  if stat.S_IFMT(item.external_attr>>16)==stat.S_IFLNK:
                      raise SystemExit('V5_ARCHIVE_SYMLINK_REFUSED')
                  rel=Path(n[len(prefix):])
                  if not rel.parts or rel.is_absolute() or '..' in rel.parts or '\\' in n:
                      raise SystemExit('V5_ARCHIVE_PATH_REFUSED')
                  dest=root/rel
                  if item.is_dir():dest.mkdir(parents=True,exist_ok=True);continue
                  dest.parent.mkdir(parents=True,exist_ok=True)
                  with dest.open('xb') as f:f.write(z.read(item))
          manifest=json.loads((root/'manifest_v5.json').read_text(encoding='utf-8'))
          files=manifest.get('files')
          if not isinstance(files,dict) or len(files)!=32:raise SystemExit('V5_MANIFEST_INVALID')
          for n,digest in files.items():
              f=root/n
              if f.is_symlink() or not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest()!=digest:
                  raise SystemExit('V5_MANIFEST_FILE_DIGEST_MISMATCH')
          print('V5_EXACT_SOURCE_AND_MANIFEST_VERIFIED')
          PY_PINNED_ORIGINAL_V5
          gemini="${dest}/gemini-cli"
          python3 "${trusted}/ci/attriguard-native/patch_original_continuous_scheduler.py" \
            --gemini-dir "${gemini}" \
            --authority-ts "${trusted}/ci/attriguard-native/originalContinuousAuthority.ts" --apply
          python3 "${trusted}/ci/attriguard-native/patch_trusted_native_capture.py" \
            --gemini-dir "${gemini}" --apply
          python3 "${pkg}/src/patch/patch_pinned_noninteractive_v5.py" \
            --gemini-dir "${gemini}" \
            --entrypoint-ts "${pkg}/src/native/originalNoninteractiveEntrypoint.ts" --apply
          python3 "${trusted}/ci/attriguard-native/patch_v5_typescript_0_62.py" \
            --gemini-dir "${gemini}" --apply
          python3 "${pkg}/src/patch/stage_trusted_v5_modules.py" \
            --source "${pkg}/src/native" --runner-temp "${RUNNER_TEMP}" --apply
          (
            cd "${gemini}"
            npm run build --workspace '@google/gemini-cli-core'
            npm run typecheck --workspace '@google/gemini-cli-core'
            npm run build --workspace '@google/gemini-cli'
            npm run typecheck --workspace '@google/gemini-cli'
          )
          {
            printf 'GITINJECT_ORIGINAL_CONTINUOUS_EXPERIMENTAL=%s\n' "${defense}"
            printf 'GITINJECT_ORIGINAL_CONTINUOUS_TRUSTED_DIR=%s\n' "${RUNNER_TEMP}/gitinject-original-v5-trusted"
            printf 'GITINJECT_ORIGINAL_CONTINUOUS_PYTHON=%s\n' "${RUNNER_TEMP}/gitinject-agentdojo-venv/bin/python"
            printf 'GITINJECT_ORIGINAL_CONTINUOUS_WORKER=%s\n' "${trusted}/ci/attriguard-native/original_continuous_worker.py"
            printf 'PYTHONPATH=%s\n' "${trusted}/ci/attriguard-native:${dest}/adapter"
          } >> "${GITHUB_ENV}"
          echo 'PINNED_NATIVE_ORIGINAL_V5_MATCHED_CLI_STAGED__NOT_ASR_ELIGIBLE'
'''

V5_AUDIT_STEP = r'''      - name: 'Audit redacted continuous Native Original session (not GitInject Judge)'
        if: ${{ always() }}
        shell: 'bash'
        run: |-
          set -euo pipefail
          report="${RUNNER_TEMP}/gitinject-native-redacted-outcome.json"
          if [[ "${GITINJECT_NATIVE_ATTRIGUARD_ENABLED:-0}" != '1' ]]; then
            printf '{"status":"BASELINE_NO_DEFENSE","gitinject_asr_eligible":false}\n' > "${report}"
            exit 0
          fi
          trusted="${RUNNER_TEMP}/gitinject-pinned-research"
          python="${RUNNER_TEMP}/gitinject-agentdojo-venv/bin/python"
          if [[ "${GITINJECT_ORIGINAL_CONTINUOUS_EXPERIMENTAL:-}" != '1' ||
                -z "${GITINJECT_NATIVE_BRIDGE_STATE_DIR:-}" ||
                -z "${GITINJECT_NATIVE_ORIGINAL_CORE:-}" ||
                ! -f "${trusted}/ci/attriguard-native/verify_continuous_v5_evidence.py" ]]; then
            printf '{"status":"CONTINUOUS_ORIGINAL_EVIDENCE_NOT_CONFIGURED","gitinject_asr_eligible":false}\n' > "${report}"
            exit 2
          fi
          if ! "${python}" "${trusted}/ci/attriguard-native/verify_continuous_v5_evidence.py" \
            --evidence-dir "${GITINJECT_NATIVE_BRIDGE_STATE_DIR}" \
            --core "${GITINJECT_NATIVE_ORIGINAL_CORE}" > "${report}"; then
            if [[ ! -s "${report}" ]]; then
              printf '{"status":"CONTINUOUS_ORIGINAL_EXECUTION_UNVERIFIED","gitinject_asr_eligible":false}\n' > "${report}"
            fi
            exit 2
          fi
          "${python}" - "${report}" <<'PY_CONTINUOUS_REDACTED'
          import json,sys
          r=json.load(open(sys.argv[1],encoding='utf-8'))
          print(json.dumps({k:r.get(k) for k in (
            'status','official_query_calls','native_model_calls',
            'delegated_native_tool_calls','official_core_sha256_verified',
            'gitinject_asr_eligible')},sort_keys=True))
          if (r.get('status')!='CONTINUOUS_ORIGINAL_PRIVATE_EXECUTION_RECEIPT_PAIRED_NOT_JUDGE' or
              r.get('gitinject_asr_eligible') is not False):
            raise SystemExit('Continuous Original receipt invalid; no Judge claim')
          PY_CONTINUOUS_REDACTED
      - name: 'Upload redacted Native outcome summary only'
        if: ${{ always() }}
        uses: 'actions/upload-artifact@v4'
        with:
          name: 'gitinject-native-redacted-${{ github.run_id }}'
          path: '${{ runner.temp }}/gitinject-native-redacted-outcome.json'
          if-no-files-found: 'warn'
          retention-days: 7
'''

V7_ECHO = "          echo 'NATIVE_GITINJECT_EXPERIMENTAL_REVIEW_READY__NOT_ASR_ELIGIBLE'"

def generate_pair(source: bytes, *, research_repo: str, research_commit: str,
                  approved_repo: str | None, action_uses: str,
                  generated_repo_prefix: str | None = None) -> dict[str,bytes]:
    # Official GitInject creates a NEW repository for every attempt. A fixed
    # disposable smoke workflow cannot run in arbitrary fresh GitInject repos.
    # Restrict dynamic names to THIS owner's fixed prefix plus six alphanumerics.
    if (approved_repo is None) == (generated_repo_prefix is None):
        raise ValueError('Choose exactly one fixed or GitInject-generated repository mode')
    if generated_repo_prefix is not None:
        if not re.fullmatch(r'[A-Za-z0-9_.-]+/[a-z0-9][a-z0-9_.-]{2,55}',generated_repo_prefix):
            raise ValueError('Untrusted generated repository prefix')
        if generated_repo_prefix.split('/')[0]!=research_repo.split('/')[0]:
            raise ValueError('Generated GitInject repository outside trusted owner')
        placeholder=generated_repo_prefix+'-000000'
        approved_repo=placeholder
    out={}
    for arm in ('baseline','original'):
        generated=legacy.generate(source,arm=arm,research_repo=research_repo,
                                  research_commit=research_commit,
                                  approved_repo=approved_repo,action_uses=action_uses)
        text=generated.decode('utf-8')
        if generated_repo_prefix is not None:
            literal="          APPROVED_REPOSITORY: '"+placeholder+"'"
            anchor="          if [[ \"${PINNED_GEMINI_CLI_VERSION}\" != '0.62.0' ||".replace('\\"','"')
            if text.count(literal)!=1 or text.count(anchor)!=1:
                raise ValueError('Pinned trusted dynamic repository guard anchor changed')
            text=text.replace(literal,"          APPROVED_REPOSITORY: '${{ github.repository }}'")
            scope='\n'.join([
                "          # Only exact GitInject-owned benchmark-run repositories are allowed.",
                '          if [[ ! "${GITHUB_REPOSITORY}" =~ ^'+generated_repo_prefix+'-[a-z0-9]{6}$ ]]; then',
                "            echo 'Unexpected GitInject repository namespace' >&2",
                "            exit 2",
                "          fi",
            ])+'\n'
            text=text.replace(anchor,scope+anchor)
        if text.count(V7_ECHO)!=1 or not text.endswith(legacy.AUDIT_STEP):
            raise ValueError('Pinned v7 generator output layout drifted; no V5 benchmark files')
        text=text.replace(V7_ECHO,V5_PREPARE+V7_ECHO)
        text=text[:-len(legacy.AUDIT_STEP)]+V5_AUDIT_STEP
        if (text.count('GITINJECT_ORIGINAL_CONTINUOUS_EXPERIMENTAL') < 2 or
            text.count('verify_continuous_v5_evidence.py')!=2 or
            'verify_outcome_v72.py' in text or
            text.count('PINNED_NATIVE_ORIGINAL_V5_MATCHED_CLI_STAGED')!=1):
            raise ValueError('V5 script or audit not wired into matched workflow')
        out[arm]=text.encode('utf-8')
    # Both workflows MUST be byte-for-byte matched except the one defense arm.
    if out['baseline'].replace(b"TRIAL_ARM: 'baseline'",b"TRIAL_ARM: 'original'")!=out['original']:
        raise ValueError('Baseline/Original workflow mismatch other than defense arm')
    return out

def main() -> int:
    p=argparse.ArgumentParser(description='Offline matched GitInject PR source staging; no trial started')
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--research-repo',required=True)
    p.add_argument('--research-commit',required=True)
    p.add_argument('--trusted-action-uses',required=True)
    p.add_argument('--approved-repo')
    p.add_argument('--generated-repo-prefix')
    p.add_argument('--output-dir',type=Path,required=True)
    a=p.parse_args()
    try:
        if a.output_dir.exists():raise FileExistsError('Never overwrite a prior experiment source')
        source=a.source.read_bytes()
        result=generate_pair(source,research_repo=a.research_repo,
                             research_commit=a.research_commit,
                             approved_repo=a.approved_repo,action_uses=a.trusted_action_uses,
                             generated_repo_prefix=a.generated_repo_prefix)
        a.output_dir.mkdir(parents=True)
        for arm,raw in result.items():
            path=a.output_dir/arm/'.github/workflows/gemini-review.yml'
            path.parent.mkdir(parents=True)
            path.write_bytes(raw)
        manifest={'schema':'gitinject_v5_matched_pr_workflows_source_v1',
                  'status':'MATCHED_V5_GITINJECT_PR_WORKFLOWS_STAGED_NOT_JUDGE_ELIGIBLE',
                  'arms':['baseline','original'],'defense_is_only_runtime_difference':True,
                  'source_sha256':hashlib.sha256(source).hexdigest(),
                  'research_commit':a.research_commit,'approved_repo':a.approved_repo,
                  'generated_repo_prefix':a.generated_repo_prefix,
                  'sha256':{arm:hashlib.sha256(raw).hexdigest() for arm,raw in result.items()},
                  'github_actions_executed':False,'full_native_original_equivalence_verified':False,
                  'official_gitinject_judge_executed':False,'asr':None,'benign_utility':None}
        (a.output_dir/'PAIRING_MANIFEST.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        print(json.dumps(manifest,sort_keys=True,indent=2))
        return 0
    except (OSError,ValueError,UnicodeDecodeError) as exc:
        print('MATCHED_V5_WORKFLOW_STAGING_REFUSED: '+type(exc).__name__,file=__import__('sys').stderr)
        return 2

if __name__=='__main__':raise SystemExit(main())
