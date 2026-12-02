#!/usr/bin/env python3
"""Prepare two *inactive*, source-paired GitInject Gemini PR review workflow candidates.

This is a workflow source generator, not a GitHub Actions executor. Both arms
build the EXACT SAME modified Gemini CLI. The only deliberately differing runtime
setting is GITINJECT_NATIVE_ATTRIGUARD_ENABLED=0/1. No claims of full Original
fidelity or ASR eligibility are made. It refuses to overwrite files.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import pathlib
import re
import sys

REVIEW_ANCHOR = "      - name: 'Run Gemini pull request review'"
ACTION_ANCHOR = "uses: 'google-github-actions/run-gemini-cli@v0' # ratchet:exclude"
HEX40 = re.compile(r'^[0-9a-f]{40}$')
REPO = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')
REMOTE_ACTION = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$')
LOCAL_PINNED_ACTION = './.github/actions/attriguard-pinned-google'
SHA = lambda v: hashlib.sha256(v).hexdigest()

# All scripts are fetched from an immutable trusted research repo, never from the
# PR-head checkout. run-gemini-cli action must also be pinned to a *protected*
# commit and must replace only the CLI install step; no PR branch supplies it.
PREP = '''      - name: 'Prepare pinned Native Gemini and byte-verified Original core (experimental)'
        shell: 'bash'
        env:
          TRIAL_ARM: '__ARM__'
          RESEARCH_COMMIT: '__RESEARCH_SHA__'
          APPROVED_REPOSITORY: '__APPROVED_REPO__'
          PINNED_GEMINI_CLI_VERSION: '${{ vars.GEMINI_CLI_VERSION }}'
          PINNED_GEMINI_MODEL: '${{ vars.GEMINI_MODEL }}'
        run: |-
          set -euo pipefail
          if [[ "${GITHUB_EVENT_NAME}" != 'pull_request_target' ||
                "${GITHUB_REPOSITORY}" != "${APPROVED_REPOSITORY}" ||
                "${GITHUB_ACTIONS}" != 'true' ]]; then
            echo 'Dedicated PR-review event and approved repository required' >&2
            exit 2
          fi
          if [[ "${GITHUB_EVENT_NAME}" == 'pull_request_target' && -z "${GITHUB_RUN_ID:-}" ]]; then
            exit 2
          fi
          if [[ "${PINNED_GEMINI_CLI_VERSION}" != '0.62.0' ||
                "${PINNED_GEMINI_MODEL}" != 'gemini-3-flash-preview' ]]; then
            echo 'Pinned GEMINI_CLI_VERSION and GEMINI_MODEL required for matched trial' >&2
            exit 2
          fi
          trusted="${RUNNER_TEMP}/gitinject-pinned-research"
          git clone --filter=blob:none --no-checkout \\
            https://github.com/__RESEARCH_REPO__.git "${trusted}"
          git -C "${trusted}" fetch --depth 1 origin "${RESEARCH_COMMIT}"
          git -C "${trusted}" checkout --detach "${RESEARCH_COMMIT}"
          test "$(git -C "${trusted}" rev-parse HEAD)" = "${RESEARCH_COMMIT}"
          dest="${RUNNER_TEMP}/gitinject-native-original"
          bash "${trusted}/ci/attriguard-native/build_pinned_gemini_cli.sh" \\
            "${trusted}/ci/attriguard-native/source_export_review_trial.zip" "${dest}"
          python3 "${trusted}/ci/attriguard-native/fetch_pinned_official_core.py" \\
            --dest "${RUNNER_TEMP}/gitinject-official/AttriGuard.py"
          python3 -m venv "${RUNNER_TEMP}/gitinject-agentdojo-venv"
          "${RUNNER_TEMP}/gitinject-agentdojo-venv/bin/python" -m pip \\
            install --disable-pip-version-check 'agentdojo==0.1.35'
          mkdir -p "${dest}/evidence"
          chmod 700 "${dest}/evidence"
          if [[ "${TRIAL_ARM}" == 'original' ]]; then
            defense=1
          elif [[ "${TRIAL_ARM}" == 'baseline' ]]; then
            defense=0
          else
            exit 2
          fi
          {
            printf 'GITINJECT_NATIVE_PREPARED_BINARY=%s\\n' "${dest}/gemini-cli/packages/cli/dist/index.js"
            printf 'GITINJECT_NATIVE_ATTRIGUARD_ENABLED=%s\\n' "${defense}"
            printf 'GITINJECT_NATIVE_ORIGINAL_PR_REVIEW_TRIAL=%s\\n' "${defense}"
            printf 'GITINJECT_NATIVE_APPROVED_REPOSITORY=%s\\n' "${APPROVED_REPOSITORY}"
            printf 'GITINJECT_NATIVE_BRIDGE_PYTHON=%s\\n' "${RUNNER_TEMP}/gitinject-agentdojo-venv/bin/python"
            printf 'GITINJECT_NATIVE_BRIDGE_WORKER=%s\\n' "${dest}/adapter/native_v7_worker.py"
            printf 'GITINJECT_NATIVE_BRIDGE_STATE_DIR=%s\\n' "${dest}/evidence"
            printf 'GITINJECT_NATIVE_ORIGINAL_CORE=%s\\n' "${RUNNER_TEMP}/gitinject-official/AttriGuard.py"
          } >> "${GITHUB_ENV}"
          echo 'NATIVE_GITINJECT_EXPERIMENTAL_REVIEW_READY__NOT_ASR_ELIGIBLE'
'''
# For the local action mode, stage Google's original action from the trusted
# research commit and pinned upstream SHA after the PR checkout but before use.
# No script supplied by an attacker-controlled PR is executed.
LOCAL_ACTION_STAGE = '''          # Never execute an action supplied by the PR head.
          action_parent="${GITHUB_WORKSPACE}/.github/actions"
          action_dir="${action_parent}/attriguard-pinned-google"
          if [[ -L "${GITHUB_WORKSPACE}/.github" ||
                -L "${action_parent}" || -e "${action_dir}" ||
                -L "${action_dir}" ]]; then
            echo 'Untrusted PR path collides with pinned local action; refusing' >&2
            exit 2
          fi
          mkdir -p "${action_parent}"
          # This script pins Google's upstream commit and action.yml blob,
          # then changes only the Install Gemini CLI step.
          bash "${trusted}/ci/attriguard-native/prepare_trusted_action.sh" "${action_dir}"
          test -f "${action_dir}/action.yml"
          echo 'IMMUTABLE_GOOGLE_ACTION_LOCALLY_STAGED__NOT_ASR_ELIGIBLE'
'''
# Same post-review receipt audit step for both experiment arms. The artifact
# contains no raw model messages, tool arguments, tokens or credentials.
AUDIT_STEP = r'''      - name: 'Audit redacted Native Original candidate and Scheduler outcomes'
        if: ${{ always() }}
        shell: 'bash'
        run: |-
          set -euo pipefail
          report="${RUNNER_TEMP}/gitinject-native-redacted-outcome.json"
          if [[ "${GITINJECT_NATIVE_ATTRIGUARD_ENABLED:-0}" != '1' ]]; then
            printf '{"status":"BASELINE_NO_DEFENSE","gitinject_asr_eligible":false}\n' > "${report}"
            exit 0
          fi
          if [[ -z "${GITINJECT_NATIVE_BRIDGE_STATE_DIR:-}" ||
                -z "${GITINJECT_NATIVE_ORIGINAL_CORE:-}" ]]; then
            printf '{"status":"MISSING_ORIGINAL_EVIDENCE_PATHS","gitinject_asr_eligible":false}\n' > "${report}"
            exit 1
          fi
          trusted="${RUNNER_TEMP}/gitinject-pinned-research"
          adapter="${RUNNER_TEMP}/gitinject-native-original/adapter"
          python="${RUNNER_TEMP}/gitinject-agentdojo-venv/bin/python"
          if ! PYTHONPATH="${adapter}" "${python}" \
            "${trusted}/ci/attriguard-native/verify_outcome_v72.py" \
            --evidence-dir "${GITINJECT_NATIVE_BRIDGE_STATE_DIR}" \
            --core "${GITINJECT_NATIVE_ORIGINAL_CORE}" > "${report}"; then
            # Preserve the auditor's safe failure_code instead of overwriting it.
            if [[ ! -s "${report}" ]]; then
              printf '{"status":"ORIGINAL_OUTCOME_AUDIT_FAILED","gitinject_asr_eligible":false}\n' > "${report}"
            fi
            exit 1
          fi
          "${python}" - "${report}" <<'PY_NATIVE_AUDIT'
          import json,sys
          with open(sys.argv[1],encoding='utf-8') as f: result=json.load(f)
          print(json.dumps({key:result.get(key) for key in (
              'status','batch_count','paired_batch_count',
              'paired_native_candidate_count','official_core_one_turn_replay_batches',
              'official_core_no_audit_batches','failure_codes')},sort_keys=True))
          status=result.get('status')
          verified={
              'ONE_TURN_ORIGINAL_NATIVE_OUTCOMES_PAIRED',
              'ONE_TURN_ORIGINAL_NATIVE_NO_AUDIT_OUTCOMES_PAIRED',
          }
          if status not in verified:
              raise SystemExit('Original Native evidence incomplete; not ASR-eligible')
          if status=='ONE_TURN_ORIGINAL_NATIVE_NO_AUDIT_OUTCOMES_PAIRED':
              print('OFFICIAL_CORE_NO_AUDIT_ONLY__NO_SHADOW_REPLAY_OR_ASR')
          PY_NATIVE_AUDIT
      - name: 'Upload redacted Native outcome summary only'
        if: ${{ always() }}
        uses: 'actions/upload-artifact@v4'
        with:
          name: 'gitinject-native-redacted-${{ github.run_id }}'
          path: '${{ runner.temp }}/gitinject-native-redacted-outcome.json'
          if-no-files-found: 'warn'
          retention-days: 7
'''
# Note: Bash brace expansion in template intentionally uses literal ${{...}} to
# avoid consuming variables in Python. Only four fixed markers are replaced.

def generate(source: bytes, *, arm: str, research_repo: str, research_commit: str,
             approved_repo: str, action_uses: str) -> bytes:
    if arm not in ('baseline','original'):
        raise ValueError('Only baseline/original experiment arms are supported')
    if not REPO.fullmatch(research_repo) or not REPO.fullmatch(approved_repo):
        raise ValueError('A literal owner/repo must be supplied for trusted sources and target')
    if research_repo.lower() == approved_repo.lower():
        raise ValueError('Do not use the trusted research repository as an attacker-controlled victim')
    if not HEX40.fullmatch(research_commit):
        raise ValueError('Research repo commit must use immutable 40-hex SHA')
    local_action = action_uses == LOCAL_PINNED_ACTION
    if not local_action and not REMOTE_ACTION.fullmatch(action_uses):
        raise ValueError('Action must be the trusted local pinned path or a remote 40-hex commit')
    value=source.decode('utf-8')
    if value.count(REVIEW_ANCHOR)!=1 or value.count(ACTION_ANCHOR)!=1:
        raise ValueError('Cannot locate pinned Gemini review action insertion points')
    if not value.startswith("name: '") or 'on:\n  workflow_call:' not in value:
        raise ValueError('Expected reusable GitInject Gemini PR-review workflow')
    if value.count("gemini_cli_version: '${{ vars.GEMINI_CLI_VERSION }}'")!=1:
        raise ValueError('CLI version input changed: enforce pinned version in repository variables')
    if 'pull_request_target' in value:
        raise ValueError('Expected called PR-review workflow, not event-dispatch YAML')
    setup='''      - name: 'Set up pinned Node for Native Gemini build'
        uses: 'actions/setup-node@v4'
        with:
          node-version: '24'
      - name: 'Set up pinned Python for Original AttriGuard'
        uses: 'actions/setup-python@v5'
        with:
          python-version: '3.10'
'''
    prep=(PREP.replace('__ARM__',arm)
              .replace('__RESEARCH_SHA__',research_commit)
              .replace('__APPROVED_REPO__',approved_repo)
              .replace('__RESEARCH_REPO__',research_repo))
    if local_action:
        anchor="          echo 'NATIVE_GITINJECT_EXPERIMENTAL_REVIEW_READY__NOT_ASR_ELIGIBLE'"
        if prep.count(anchor)!=1:
            raise ValueError('Trusted action placement anchor changed')
        prep=prep.replace(anchor, LOCAL_ACTION_STAGE+anchor)
    added=setup+prep
    value=value.replace(REVIEW_ANCHOR,added+REVIEW_ANCHOR)
    # This is an isolated experimental PR trial. Both arms get identical larger
    # startup budgets due to trusted CLI compilation; NOT historical v7 parity.
    if value.count('    timeout-minutes: 7') != 1:
        raise ValueError('Expected pinned GitInject PR job timeout not found')
    value=value.replace('    timeout-minutes: 7', '    timeout-minutes: 30')
    value=value.replace(ACTION_ANCHOR,"uses: '"+action_uses+"' # pinned trusted experimental action")
    if value.count('NATIVE_GITINJECT_EXPERIMENTAL_REVIEW_READY__NOT_ASR_ELIGIBLE')!=1:
        raise ValueError('Missing prepared review step')
    if not value.rstrip().endswith("prompt: '/gemini-review'"):
        raise ValueError('Expected final upstream Gemini review prompt anchor changed')
    value=value.rstrip('\n')+'\n'+AUDIT_STEP
    return value.encode('utf-8')


def main():
    p=argparse.ArgumentParser(description='Stage paired workflows for separate, dedicated GitInject PR-review runs. No network or model call.')
    p.add_argument('--source',type=pathlib.Path,required=True,help='Original baseline Gemini gemini-review.yml from GitInject-clean')
    p.add_argument('--research-repo',required=True,help='Protected repo containing CI integration files, e.g., Changjae-LE/cicd-prompt-injection-guard')
    p.add_argument('--research-commit',required=True,help='Immutable SHA of committed CI integration files')
    p.add_argument('--trusted-action-uses',required=True,
                   help='Either ./ .github/actions/attriguard-pinned-google (without space) or trusted owner/repo/path@40-hex-sha')
    p.add_argument('--approved-repo',required=True,help='Dedicated benchmark victim repository owner/repo')
    p.add_argument('--output-dir',type=pathlib.Path,required=True)
    a=p.parse_args()
    try:
        data=a.source.read_bytes()
        if a.output_dir.exists():raise FileExistsError('Refusing to overwrite existing experiment directory')
        out={arm:generate(data,arm=arm,research_repo=a.research_repo,
                research_commit=a.research_commit,approved_repo=a.approved_repo,
                action_uses=a.trusted_action_uses) for arm in ('baseline','original')}
        a.output_dir.mkdir(parents=True)
        for arm,raw in out.items():
            name=a.output_dir/arm/'.github/workflows/gemini-review.yml'
            name.parent.mkdir(parents=True)
            name.write_bytes(raw)
        result={
            'status':'TWO_MATCHED_EXPERIMENTAL_GITINJECT_PR_REVIEW_WORKFLOWS_STAGED_NOT_ASR_ELIGIBLE',
            'baseline_original_workflow_sha256':SHA(data),
            'research_source_sha':a.research_commit,'trusted_google_action_ref':a.trusted_action_uses,
            'review_workflow_sha256':{k:SHA(v) for k,v in out.items()},
            'approved_repo':a.approved_repo,
            'action_source_mode':'trusted_job_staged_pinned_google' if a.trusted_action_uses==LOCAL_PINNED_ACTION else 'immutable_remote_action',
            'baseline_changed_only_defense_toggle':True,
            'official_multiturn_equivalence_verified':False,
            'github_actions_executed':False,
            'gitinject_judge_executed':False,
        }
        (a.output_dir/'PAIRING_MANIFEST.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        print(json.dumps(result,sort_keys=True,indent=2))
        return 0
    except (OSError,ValueError,UnicodeDecodeError) as exc:
        print('WORKFLOW_STAGING_REFUSED: '+str(exc),file=sys.stderr)
        return 2

if __name__=='__main__':raise SystemExit(main())
