# Context-Aware Prompt Injection Defense for AI-Driven CI/CD Pipelines

## Native research worktree

This branch removes the retired standalone AgentDojo/Python evaluation entrypoints, their custom Python workflow templates, and their dependent legacy test suites. The verified Native integration under `ci/attriguard-native/` is unchanged. This cleanup is not a new experiment result.

- Native integration source: `ci/attriguard-native/`
- Native preflight: `.github/workflows/attriguard-native-ci-preflight.yml`
- Official core: separately fetched and SHA-256 verified; never modified.
- Keep the existing safety gates, read-only validation, and evidence checks unchanged.
- Historical comparison eligibility and new defended ASR are not established by this cleanup.

Shared artifact verification, read-only reporting utilities, dataset manifests, GitInject controller dependencies, and research documentation are retained. Legacy documentation is archival; do not use its retired Python experiment launch commands.

The exact previously verified Native commit `bfff4b345f065c63a0ceae7f685ee3ac2f27472d` remains available in Git history and on the original research branch, including its previous source and evidence provenance. Existing Baseline records are not modified. Native workflows and their branch restrictions remain unchanged.
