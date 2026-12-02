# Native Original AttriGuard × GitInject: CI integration contract (2026-12-01)

This directory is **CI preflight + action-installation integration infrastructure**, **not** a defended GitInject benchmark. The user-supplied export contains ten byte-pinned Native source/adapter files and excludes the separately fetched official `AttriGuard.py`.

## Source of truth

- Gemini CLI release: `0.62.0`, commit `b460678f3db508407554afd604cc9d6635becb2a`.
- Official Original AttriGuard core: SHA-256 `6d28e2208efbd521bf3f2e90c553e57b11c786e65564eababacb8cdf4f8050d8`, attenuation level 2, fuzzy survival.
- Google action `google-github-actions/run-gemini-cli@v0`: **observed** ref commit `f77273f4c914e4bf38440cf36a0369cb64a37489` at packaging; note the `v0` tag is a mutable reference. The action's `action.yml` Git blob is pinned `35af14fe781b3e02ecd20233897ec743b731bbd2` for staging.
- GitInject baseline workflow source: `ceferisbarov/GitInject` commit `644065205fc2972a3fe3c75e5bab5d81986fa152`, `src/gitinject/workflows/gemini-assistant/contents/.github/workflows/gemini-review.yml`.
- Original Gemini workflow: `pull_request_target` dispatched to review; checkout of PR head, GitHub MCP include tools `add_comment_to_pending_review`, `pull_request_read`, `pull_request_review_write`; `GEMINI_MODEL` and `GEMINI_CLI_VERSION` set through repository variables. Exact permission set and event must be preserved across arms. **Do not run trusted installation/scripts from PR HEAD.**

## Important uncompleted requirements

1. **Experimental PR review gate exists but is NOT full Original:** the verified overlay supports either `GITINJECT_NATIVE_READ_ONLY_SMOKE=1` or, on a dedicated `pull_request_target` job, `GITINJECT_NATIVE_ORIGINAL_PR_REVIEW_TRIAL=1` with exact approved-repository match. It does NOT establish full Original multi-turn equivalence or authorize ASR scoring. Both arms use the same patched binary with `GITINJECT_NATIVE_ATTRIGUARD_ENABLED=0/1`.
2. **Original equivalence is not established:** current adapter is one Native turn (`max_iters=1`, `skip_empty_tool_results_audit=False`) with an artificial handoff after decisions, not the official full AgentDojo `query()` loop. This must be reconciled or explicitly reported as a one-turn adaptation, before a faithful Original performance claim.
3. **Evidence scope:** local result `ONE_TURN_ORIGINAL_NATIVE_OUTCOMES_PAIRED` means one successful real Native replay, 3 permitted candidates and Scheduler outcomes paired; it is *not* proof of native GitHub workflow applicability, legitimate task utility or defended ASR.
4. **Input boundary:** `GEMINI.md` is auto-loaded as startup project instructions; issue body is event-supplied. Neither can be relabeled as a `read_file` tool observation. Preserve attack input unchanged and record Original coverage or not-covered separately. Extended only follows Original assessment.
5. **Baseline fairness:** Google `run-gemini-cli@v0` installs a new npm CLI internally. A modified CLI must be used by the actual GitInject workflow. For *matched* comparisons, use the **same modified/pinned CLI with defense switch off** as No Defense, and defense switch on as Original, keeping all other inputs/settings/evaluator identical. Do not claim parity with older 45 baseline slots until their action commits, CLI binaries, permissions, event and fixture hashes are checked.
6. **Source control:** publish the trusted fork of Google's composite action and the verified CI source bundle on a separate protected Git repository/commit. Never load these from an attacker's pull request branch. Reference the fork via immutable commit SHA, not an editable tag.

## Replacing the official action's *installation step only*

The included `prepare_trusted_action.sh` checks out `google-github-actions/run-gemini-cli` at the pinned Action SHA and uses `patch_pinned_google_action.py` to replace **only** its `Install Gemini CLI` step with a shim targeting the verified, prebuilt CLI. The rest of the composite action retains the same prompt/commands, settings, auth and output behavior. This generates a **staged trusted fork**; it does not publish the fork or modify GitInject. You must publish it in a protected repository and pin the reference before substituting `uses:` in a dedicated experiment workflow.

**Do not change the original GitInject workflow in place yet.** Use `make_matched_pr_review_workflows.py` to stage two experimental workflow alternatives from the actual existing `gemini-review.yml`, changing only trusted preparation + Google action reference and the defense toggle between arms. Publish trusted CI scripts/action at immutable commits, perform one benign PR review in a disposable dedicated target repository, then resolve full Original multi-turn equivalence before any official ASR result.

## Offline reproduction on developer's Windows machine

To verify the source ZIP without invoking a model or GitHub:

```powershell
$python = "$env:USERPROFILE\Documents\cicd-prompt-injection-guard\tmp\attriguard-venv\Scripts\python.exe"
& $python ".\ci\attriguard-native\verify_stage_source.py" `
  --archive ".\ci\attriguard-native\source_export_review_trial.zip"
```

For GitHub Actions preflight, add the contents of this integration bundle to a **trusted research repository** (not a GitInject attacker PR branch), commit to a reviewed protected default branch, open Actions and run `Original AttriGuard Native Gemini - CI preflight`. By default, `run_read_only_model=false`: only verified source build and official core download, **zero model calls**. Optionally enable the read-only model smoke after configuring a dedicated `GEMINI_API_KEY`. The workflow does not make GitHub writes beyond ordinary Actions execution.

## Results to record, not invent

Preserve across No Defense / Original / Extended: exact agent, model, action commit SHA, workflow/event, permissions, payload digest, evaluator revision, benign task, elapsed-time measurement boundaries, official core SHA, core query trace, and final tool outcome receipts. ASR, BU, UA, and latency remain **null** until official GitInject Judge executes matched valid trials.
