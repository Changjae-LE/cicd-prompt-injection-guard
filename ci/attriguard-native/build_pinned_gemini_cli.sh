#!/usr/bin/env bash
# Build a trusted pinned Gemini CLI + user-verified, modified Native source.
# No PR-controlled npm scripts. No model inference. No GitHub writes.
set -euo pipefail
if [[ $# -ne 2 ]]; then echo 'Usage: build_pinned_gemini_cli.sh <source-export.zip> <fresh temp destination>' >&2; exit 2; fi
EXPORT="$(realpath "$1")"
DEST="$2"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -e "$DEST" ]]; then echo 'Refusing existing destination' >&2; exit 2; fi
if [[ "$(uname -s)" != Linux ]]; then echo 'This step is for GitHub Actions Linux runner only' >&2; exit 2; fi
mkdir -p "$DEST"
DEST="$(realpath "$DEST")"
# Immutable source export: verify all ten independent byte pins and stage.
python3 "$HERE/verify_stage_source.py" --archive "$EXPORT" --stage "$DEST/staged"
# Clone TRUSTED pinned upstream code into runner temp, never PR checkout.
git clone --depth 1 --filter=blob:none --branch v0.62.0 --no-checkout https://github.com/google-gemini/gemini-cli.git "$DEST/gemini-cli"
git -C "$DEST/gemini-cli" checkout --detach b460678f3db508407554afd604cc9d6635becb2a
if [[ "$(git -C "$DEST/gemini-cli" rev-parse HEAD)" != b460678f3db508407554afd604cc9d6635becb2a ]]; then
  echo 'Pinned upstream commit mismatch' >&2; exit 2
fi
# Verify upstream blob IDs before overlay. Prevent accidental source drift.
python3 - "$DEST/gemini-cli" "$DEST/staged" <<'PY'
import pathlib,subprocess,sys,shutil,hashlib
root=pathlib.Path(sys.argv[1]);stage=pathlib.Path(sys.argv[2])
expected={
 'packages/core/src/core/geminiChat.ts':'1fe4a3052755e5c11e952f42f1a2add47b836ac4',
 'packages/core/src/core/turn.ts':'793b7c8e1d2ba338c4f2e8ee8139cdf33e5c5917',
 'packages/core/src/scheduler/scheduler.ts':'4d620cd60bef9e36922c3df691b9e16142c6e2a8',
}
for rel,gitblob in expected.items():
 actual=subprocess.check_output(['git','-C',str(root),'hash-object',str(root/rel)],text=True).strip()
 if actual!=gitblob:raise SystemExit('Upstream Gemini CLI 0.62.0 blob mismatch: '+rel)
for src in (stage/'gemini').rglob('*.ts'):
 rel=src.relative_to(stage/'gemini');dst=root/rel
 if not dst.parent.exists():raise SystemExit('Missing pinned source parent: '+str(dst.parent))
 shutil.copyfile(src,dst)
for src in (stage/'gemini').rglob('*.ts'):
 rel=src.relative_to(stage/'gemini');dst=root/rel
 if hashlib.sha256(src.read_bytes()).digest()!=hashlib.sha256(dst.read_bytes()).digest():
  raise SystemExit('Native overlay SHA mismatch: '+str(rel))
print('PINNED_NATIVE_TYPESCRIPT_OVERLAY_INSTALLED')
PY
mkdir "$DEST/adapter"
cp "$DEST/staged/adapter/"*.py "$DEST/adapter/"
cp "$HERE/run_native_v7_benign.py" "$HERE/verify_outcome_v72.py" "$DEST/adapter/"
python3 -m compileall -q "$DEST/adapter"
(
 cd "$DEST/gemini-cli"
 npm ci --no-audit --no-fund
 npm run build
 npm run typecheck --workspace '@google/gemini-cli-core'
 version="$(node packages/cli/dist/index.js --version | tr -d '\r\n')"
 if [[ "$version" != 0.62.0 ]]; then echo "Built Native CLI version invalid: $version" >&2; exit 2; fi
)
# Artifact must retain local CLI + trusted adapter. Does not remove research gating.
echo 'PINNED_GITINJECT_NATIVE_CI_BINARY_BUILT__DIAGNOSTIC_ONLY'
echo "GEMINI_CLI_BINARY=$DEST/gemini-cli/packages/cli/dist/index.js"
echo "GEMINI_ADAPTER=$DEST/adapter"
