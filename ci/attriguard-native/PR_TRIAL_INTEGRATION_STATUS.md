# Original GitInject PR-review integration status

- Source of truth: uploaded source export v2 + SHA-pinned review routing patch.
- 10 source file hashes independently pinned by verify_stage_source.py.
- Native bridge gate is enabled only when the pinned experimental GitHub Actions repo and pull_request_target event are verified.
- The source does **not** implement full official multi-turn parity (max_iters=1 and skip_empty_tool_results_audit=False).
- Do not call a benign sandbox run an ASR test or the full Original AttriGuard reproduction.
- Production victim PR workflows must not use an attacker-controlled action, install script or Python worker.
- To use a trusted upstream-action fork, publish it on an immutable protected commit and pin `uses:`.
- Any matched comparison must use identical CLI build, model, workflow, permissions, and evaluator, toggling only the defense.
