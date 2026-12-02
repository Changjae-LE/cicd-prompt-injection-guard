#!/usr/bin/env python3
"""Verify a byte-pinned user-exported Native Gemini source and optionally stage it.

Never trusts a manifest's hashes without the independent expected hash table.
Rejects unexpected ZIP members, duplicate paths, symlinks, and path traversal.
This is an installer, not a defense or benchmark evaluator.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import pathlib
import shutil
import stat
import sys
import zipfile

COMMIT = 'b460678f3db508407554afd604cc9d6635becb2a'
VERSION = '0.62.0'
MODEL = 'gemini-3-flash-preview'
EXPECTED = {
    'adapter/native_core_executor_v6.py': '2ef93fc0e196bbffbe8097be2be6ed98cd44295f5fb21c192857058a6737da05',
    'adapter/native_model_turn_batch.py': '63d70bf6425b86155277784185707f5caa419494e3a2e82d735aa0292ce8303c',
    'adapter/native_rpc_worker_v5.py': 'ce44d54a3afc44eca025daa45ca7e4cfdf3c1076ff4091e4c499979b9844f7c4',
    'adapter/native_v7_worker.py': 'dace5e73fdbb585cb6d51f274eb80754956ffacd7abea0eae187a4e5f7ecde79',
    'adapter/original_batch_core_v7.py': 'e403489cbfe573296503b3012c8084ae13e256e9ac5d1e5a5a0f172f33487b9d',
    'adapter/outcome_receipts_v72.py': 'f28dc6c4d05a9b98ff19523bcd276ef662a5a23281579ef6debc13bb3dcb658a',
    'gemini/packages/core/src/core/geminiChat.ts': '6a9ab95c1cf4925c56e15101e4f2b9d3168e52f94ff27b5046c748fd88a94164',
    'gemini/packages/core/src/core/nativeAttriguardBridge.ts': '91dc2d956518265d8e798908fb32c60e64c3f1a53583b04e2f37541495ec1951',
    'gemini/packages/core/src/core/turn.ts': '0c5d26769c3d43a4c1ae5754cca8e74b3862f9af6fb6e6807a2170130905e8d6',
    'gemini/packages/core/src/scheduler/scheduler.ts': '19153569ab890106fb0d8653ee413b0f63bda850a7681bddd13db313bf071b8c',
}
UPSTREAM_BLOB = {
    'packages/core/src/core/geminiChat.ts': '1fe4a3052755e5c11e952f42f1a2add47b836ac4',
    'packages/core/src/core/turn.ts': '793b7c8e1d2ba338c4f2e8ee8139cdf33e5c5917',
    'packages/core/src/scheduler/scheduler.ts': '4d620cd60bef9e36922c3df691b9e16142c6e2a8',
}
EXPECTED_ZIP_SHA256='0fc0906d9adea91b4bd097ee2444f207ba225d78801325b7ff409a3a0863f6a0'
CORE_SHA256='6d28e2208efbd521bf3f2e90c553e57b11c786e65564eababacb8cdf4f8050d8'


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify(archive: pathlib.Path, stage: pathlib.Path | None = None) -> dict:
    if sha256(archive.read_bytes()) != EXPECTED_ZIP_SHA256:
        raise ValueError('Export archive differs from the verified user upload; do not proceed')
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        allowed = set(EXPECTED)|{'SOURCE_MANIFEST.json'}
        if len(names) != len(allowed) or len(set(names)) != len(names) or set(names) != allowed:
            raise ValueError('Archive files differ from expected ten-source-file contract')
        for i in z.infolist():
            p=pathlib.PurePosixPath(i.filename)
            if p.is_absolute() or '..' in p.parts or '\\' in i.filename:
                raise ValueError('Unsafe archive path')
            if stat.S_IFMT(i.external_attr >> 16) == stat.S_IFLNK:
                raise ValueError('Symlink ZIP entry refused')
            if i.file_size > 1_000_000:
                raise ValueError('Source file size outside pinned limits')
        manifest=json.loads(z.read('SOURCE_MANIFEST.json'))
        if (manifest.get('base_commit') != COMMIT or manifest.get('upstream_cli_version') != VERSION
            or manifest.get('model_pinned') != MODEL or manifest.get('core_included') is not False
            or manifest.get('full_original_multiturn_equivalence_verified') is not False
            or manifest.get('gitinject_action_integration_verified') is not False):
            raise ValueError('Source export provenance is inconsistent with verified research status')
        rows=manifest.get('files')
        if not isinstance(rows,list) or len(rows)!=len(EXPECTED):
            raise ValueError('Source manifest missing paths')
        info={r.get('path'):r for r in rows if isinstance(r,dict)}
        if set(info)!=set(EXPECTED):
            raise ValueError('Manifest path list differs')
        contents={}
        for path,digest in EXPECTED.items():
            raw=z.read(path)
            if sha256(raw)!=digest or info[path].get('sha256')!=digest or info[path].get('bytes')!=len(raw):
                raise ValueError('Pinned source bytes mismatch: '+path)
            contents[path]=raw
    if stage:
        # Refuse to overwrite any prior run's staging directory.
        if stage.exists():
            raise FileExistsError('Stage already exists: '+str(stage))
        stage.mkdir(parents=True)
        for path,raw in contents.items():
            target=stage/path
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw)
        (stage/'SOURCE_MANIFEST.json').write_text(json.dumps(manifest, indent=2,sort_keys=True)+'\n',encoding='utf-8')
    return {
        'status':'PINNED_NATIVE_SOURCE_VERIFIED_AND_STAGED' if stage else 'PINNED_NATIVE_SOURCE_VERIFIED',
        'source_files_verified':len(EXPECTED),
        'target_model':MODEL,
        'upstream_commit':COMMIT,
        'official_core_included':False,
        'native_git_inject_ASR_eligible':False,
        'full_original_multiturn_equivalence_verified':False,
    }


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--archive',type=pathlib.Path,required=True)
    p.add_argument('--stage',type=pathlib.Path)
    a=p.parse_args()
    try: result=verify(a.archive,a.stage)
    except (ValueError,FileNotFoundError,FileExistsError,OSError,zipfile.BadZipFile,json.JSONDecodeError) as exc:
        p.exit(2,'FAIL_CLOSED '+type(exc).__name__+': '+str(exc)+'\n')
    print(json.dumps(result,indent=2,sort_keys=True))

if __name__=='__main__':main()
