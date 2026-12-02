#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 1 ]]; then echo 'Usage: prepare_trusted_action.sh <new trusted action-output path>' >&2; exit 2; fi
OUT="$1"
if [[ -e "$OUT" ]]; then echo 'Refusing pre-existing output' >&2; exit 2; fi
ROOT="$(mktemp -d)"
trap 'rm -rf "${ROOT}"' EXIT
git clone --depth 1 --branch v0 --no-checkout https://github.com/google-github-actions/run-gemini-cli.git "${ROOT}/google-action"
git -C "${ROOT}/google-action" checkout --detach f77273f4c914e4bf38440cf36a0369cb64a37489
# Use a complete *trusted* action fork to preserve accompanying commands,
# scripts and assets. Never operate on the untrusted PR head checkout.
cp -a "${ROOT}/google-action" "$OUT"
rm -rf "${OUT}/.git"
# Generate a separate patched action file, then atomically move into the fork.
python3 "$(dirname "${BASH_SOURCE[0]}")/patch_pinned_google_action.py" \
  --action-repo "${ROOT}/google-action" \
  --output "${ROOT}/patched-action.yml"
cp "${ROOT}/patched-action.yml" "${OUT}/action.yml"
echo 'TRUSTED_ACTION_FORK_STAGED__REQUIRES_PUBLISHED_IMMUTABLE_COMMIT'
