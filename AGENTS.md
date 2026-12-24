# AGENTS.md

This repository is the source catalog for RagnarSec hardened images: recipes,
per-image contracts, structural tests and a guarded CI pipeline. It never holds
deployments, inventories, credentials or environment-specific data.

`development` is integration and accepts ordinary pull requests. `staging` and
`main` only accept reviewed promotion trees; publication is a separate approved
run on `main`. Do not propose direct pushes, rebases, force pushes or bypasses on
the long-lived branches.

Review agents are advisory. Never approve or merge a pull request, and never
treat an agent review, a green check or a signed receipt as approval by itself.

## Code Review Rules

### Dependency and supply-chain updates

- Review every `fix/dependency-*` pull request as untrusted input, including
  pull requests opened by Renovate. The `dependencies` label and a green receipt
  are not approval.
- Flag as P1 any dependency update that touches control-plane paths:
  `renovate.json`, `versions.json`, `policy.json`, `budgets.json`,
  `budget-overrides.json`, `Jenkinsfile`, `.github/**`, `.githooks/**`,
  `tools/**`, `tests/**`, `receipts/**`, `reconciliation/**` or `vex/**`.
  Safe path: a separate pull request reviewed by the repository owner.
- For each changed image reference, verify that the new digest resolves to the
  same registry and repository, covers both `linux/amd64` and `linux/arm64`, and
  still belongs to the same upstream project. A single-platform digest, a
  registry or repository change, or a floating tag presented as a pin is P1.
- Confirm `receipts/ansible/<content-sha>.json` exists for the first commit of
  the pull request, that the receipt's `target_commit_sha` equals that commit and
  that `result` is `pass`. A receipt bound to a different commit is P1: the
  validated tree is not the tree being merged.
- Treat the receipt as evidence that validation ran, not as approval. Never
  approve or merge because checks are green.
- Flag as P1 a major image bump, or any digest whose upstream release notes show
  a breaking change in entrypoint, runtime user, exposed port or base
  filesystem, when the image contract does not cover that change.

### Control plane

- Never approve a change that weakens a gate: new bypasses, `--admin`, relaxed
  required checks, removed signatures, disabled scans, or configuration that
  masks an invalid preset. Safe path: report the defect and fix it at its source
  with owner approval.
- Never approve a change to `receipts/**` other than the single versioned receipt
  that is the sole addition to its parent commit.

### Evidence and secrets

- No tokens, passwords, private keys, inventories, TLS material or internal
  network details in any file, commit or comment. If a diff contains one, stop
  and report it as P1 without quoting the value.
- The signed Ansible receipt is the intended public evidence of the trusted
  runner that produced it. Its `host_id`, `actor`, `key_id` and capture paths
  are part of the verified schema: the receipt is signed over those exact bytes
  and the gate rejects any edit. Treat them as runner provenance, not as a leak,
  and flag as P1 any host-specific value outside that receipt.
