#!/usr/bin/env python3
"""Produce a *trusted fork* of run-gemini-cli@v0 by replacing its CLI install step.

NOT authorized for GitInject defended ASR. Original prompts, auth, MCP settings,
command install and output formats are preserved by editing just one step.
The source must be obtained at the pinned action commit, never from attacker PR.
"""
from __future__ import annotations
import argparse
import pathlib
import shutil
import subprocess
import sys

ACTION_COMMIT='f77273f4c914e4bf38440cf36a0369cb64a37489'
ACTION_BLOB='35af14fe781b3e02ecd20233897ec743b731bbd2'
INSTALL_ANCHOR="    - name: 'Install Gemini CLI'"
RUN_ANCHOR="    - name: 'Run Gemini CLI'"
STEP = """    - name: 'Install pinned research Native Gemini CLI'
      id: 'install'
      shell: 'bash'
      env:
        GEMINI_CLI_VERSION: '${{ inputs.gemini_cli_version }}'
        EXTENSIONS: '${{ inputs.extensions }}'
      run: |-
        set -euo pipefail
        if [[ "${GEMINI_CLI_VERSION:-}" != '0.62.0' ]]; then
          echo 'Pinned Original experiment requires GEMINI_CLI_VERSION=0.62.0' >&2
          exit 2
        fi
        # The caller must have built the verified source in trusted RUNNER_TEMP.
        # Never source this path, or this action, from the PR head checkout.
        : "${GITINJECT_NATIVE_PREPARED_BINARY:?Missing trusted prebuilt CLI}"
        root="$(realpath -e "${RUNNER_TEMP}")"
        cli="$(realpath -e "${GITINJECT_NATIVE_PREPARED_BINARY}")"
        case "${cli}" in
          "${root}"/*) ;;
          *) echo 'Refusing CLI outside trusted RUNNER_TEMP' >&2; exit 2 ;;
        esac
        test "$(node "${cli}" --version | tr -d '\\r\\n')" = '0.62.0'
        shim_dir="${RUNNER_TEMP}/gitinject-native-gemini-shim"
        mkdir -p "${shim_dir}"
        cat > "${shim_dir}/gemini" <<'GEMINI_LAUNCHER'
        #!/usr/bin/env bash
        set -euo pipefail
        exec node "${GITINJECT_NATIVE_PREPARED_BINARY}" "$@"
        GEMINI_LAUNCHER
        chmod 700 "${shim_dir}/gemini"
        echo "${shim_dir}" >> "${GITHUB_PATH}"
        # Preserve the official action's optional extension installation step.
        if [[ -n "${EXTENSIONS:-}" ]]; then
          echo "${EXTENSIONS}" | jq -r '.[]' | while IFS= read -r extension; do
            extension="$(echo "${extension}" | xargs)"
            if [[ -n "${extension}" ]]; then
              echo Y | "${shim_dir}/gemini" extensions install "${extension}"
            fi
          done
        fi
        echo 'PINNED_NATIVE_CLI_SELECTED__NOT_BENCHMARK_CERTIFIED'
"""


def command(cwd:pathlib.Path,*args:str)->str:
    return subprocess.check_output(args,cwd=cwd,text=True,stderr=subprocess.DEVNULL).strip()


def patch(source:pathlib.Path, output:pathlib.Path, *, commit:str, blob:str)->dict:
    # The file must be from the pinned upstream action checkout.
    if commit!=ACTION_COMMIT or blob!=ACTION_BLOB:
        raise ValueError('Official action revision/blob mismatch; refusing to patch')
    data=source.read_bytes()
    # This file is UTF-8 and uses LF; no normalization or YAML round-trip.
    text=data.decode('utf-8')
    if text.count(INSTALL_ANCHOR)!=1 or text.count(RUN_ANCHOR)!=1:
        raise ValueError('Official action install-step anchors changed')
    left=text.index(INSTALL_ANCHOR); right=text.index(RUN_ANCHOR)
    if left>=right or 'npm install' not in text[left:right] or 'GEMINI_CLI_VERSION' not in text[left:right]:
        raise ValueError('Cannot identify original install step safely')
    new=text[:left]+STEP+text[right:]
    if new[:left]!=text[:left] or new[left+len(STEP):]!=text[right:]:
        raise ValueError('Unexpected modifications outside install step')
    if output.exists(): raise FileExistsError('Refusing to overwrite patched action')
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('w',encoding='utf-8',newline='\n') as stream:
        stream.write(new)
    return {'status':'PINNED_GOOGLE_ACTION_INSTALL_ONLY_PATCHED',
            'source_action_commit':ACTION_COMMIT,
            'source_action_blob':ACTION_BLOB,
            'output':str(output),
            'production_gitinject_trials_enabled':False}


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--action-repo',type=pathlib.Path,required=True,
                   help='separate checkout of google-github-actions/run-gemini-cli at pinned commit')
    p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args()
    try:
        commit=command(a.action_repo,'git','rev-parse','HEAD')
        blob=command(a.action_repo,'git','hash-object','action.yml')
        result=patch(a.action_repo/'action.yml',a.output,commit=commit,blob=blob)
        import json;print(json.dumps(result,indent=2,sort_keys=True))
    except (FileNotFoundError,ValueError,OSError,subprocess.CalledProcessError) as e:
        p.exit(2,'TRUSTED_ACTION_PATCH_FAILED '+type(e).__name__+'\n')

if __name__=='__main__':main()
