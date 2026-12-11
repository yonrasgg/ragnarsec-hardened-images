# Protected promotion policy: activation and acceptance

This runbook describes reusable policy and the observations needed to activate
it. A patch or a local test run is not evidence that GitHub or Jenkins enforces
the policy. Keep `PUBLISH=false` during qualification.

## Executable responsibilities

| Component | Responsibility | Authority it does not provide |
|---|---|---|
| `tools/promotion_candidate.py` | Verify a direct development-to-staging or staging-to-main merge against protected target policy and live refs. | No signature, push, merge or release. |
| `tools/verify_protected_promotion.sh` | Check Jenkins PR context and exact checkout; load the evaluator from the protected target in an isolated worktree. | No proof that an untrusted PR cannot omit the adapter. |
| `tools/prepare_staging_draft.py` | Bind an integration to its Ansible evidence and prepare one staging draft. | No staging merge or fabricated receipt. |
| `tools/prepare_main_draft.py` | Verify owner staging review, Actions/Jenkins evidence and inherited Ansible provenance; prepare one ordinary main draft. | No reconciliation signature, automatic main merge or publication. |
| `tools/promotion_evidence.py` | Evaluate a supplied multi-image evidence contract offline. | No authentication or server-side merge enforcement. |
| `tools/collect_promotion_evidence.py` | Read authenticated GitHub/Jenkins metadata, recheck refs and compare the complete image plan with archived evidence. | No scheduling, check emission, merge, or assumption that candidate-controlled artifacts prove protected execution. |

The only promotion sources are `development` for `staging`, and `staging`
for `main`, in the same repository. Promotions retain both parents and the exact
reviewed source tree. New feature, fix and dependency branches enter through
`development`; they cannot target either release branch. Equal content does not
justify dropping ancestry. See [protected promotion checks](../../CONTRIBUTING.md#protected-promotion-checks).

Historical signed reconciliation artifacts retain their original scope. They
are not an alternative route for new promotions and do not authorize per-PR
exceptions. A conflict is resolved through a reviewed correction entering
`development`, with its own checks and evidence.

## Activate the protected policy

1. Record fresh `development`, `staging` and `main` SHAs and the intended patch
   hash. Keep candidate work in an isolated checkout. Enter code changes through
   `fix/*` and qualify the exact revision with the existing Ansible, Actions and
   Jenkins controls. A receipt for an earlier tree cannot attest the new one.
2. Determine how the currently enforced policy can admit its own update. If it
   rejects the direct promotion, stop only that protected write and give
   the owner the exact files, before/after hashes, current policy rejection,
   rollback and proposed activation path. Do not claim an earlier bootstrap
   authorization, weaken required checks, or execute the new PR evaluator to
   make its own privileged check green. The activation decision must identify
   the authorized mechanism and writer before applying it.
3. Verify the reviewed evaluator and all imports at each protected target that
   will execute it. Enable neither the new Jenkins call nor draft creation on a
   target that still has an incompatible evaluator. An unsupported CLI or old
   policy is a visible failure, not a fallback to candidate code.
4. Qualify GitHub and Jenkins on the same real PR head and current target. Keep
   candidate bytes out of privileged publishing contexts. The Jenkins job or a
   protected controller must independently require the adapter and authenticate
   the resulting exact-head evidence; a call inside the PR Jenkinsfile alone
   does not establish that trust boundary.
5. Configure stable PR discovery for the approved repository and supported
   routes through reviewed Jenkins configuration. Use exact-head origin PR discovery and exclude forks. Automatic PR validation
   must retain `PUBLISH=false`; protected branch jobs must not acquire automatic
   publication from that change. Validate the effective configuration and one
   real indexing-triggered run. Retain its previous configuration and a scoped
   rollback; no per-PR filter additions are part of the steady-state flow.

## Negative acceptance cases

Run isolated local fixtures first, then the applicable controlled CI checks.
Keep each receipt's head, base, candidate tree, policy revision and emitter.

| Case | Required observation |
|---|---|
| Ordinary route has no changes, a conflict, or a different resulting tree | Candidate evaluation fails; no merge is authorized. |
| Promotion originates from a feature/fix branch, another repository, or skips a protected stage | Both evaluators reject the route. |
| Source, target or candidate moves during evaluation | Evidence becomes stale and the attempt fails. |
| PR replaces its own verifier or workflow | Protected evaluator is still used; draft provenance rejects a changed workflow definition. |
| Latest Actions attempt or Jenkins status is pending/failed | An older successful result cannot create the main draft. |
| Ansible receipt/check belongs to a different integration | Main draft remains held; no replacement receipt is fabricated. |
| Main PR already exists or refs change before creation | No duplicate or outdated draft is created. |
| Only one platform or one image is validated | The full native multi-image plan remains incomplete. |

Enable `RAGNARSEC_CREATE_MAIN_DRAFTS` only after its read-only preflight and draft
permissions have been observed with real metadata. For Ansible, distinguish the
accepted `fix/*` integration evidence from a new check on a promotion head. If
every promotion head must carry a separate `ansible/validate`, define and qualify
that protected publisher contract explicitly; this draft verifier does not
invent that check.

## Complete automation and release

Keep the owner review and two-parent merge to staging. Automated main merge additionally
needs acceptance of the authenticated collector, independent protected execution
and server-side stale-base protection described
in [the evidence gate contract](promotion-evidence-gate.md). A head-only compare
does not prevent the base moving after a check. Required emitters, all native
image lanes, SBOM/scan receipts and any merge-candidate integration must be
proven against the real services before enabling automatic merge.

Publication is a separate approved run on the final verified main commit. It
must use the validated digests and signatures; a green development test suite
or a signed reconciliation is not release admission. Destination admission,
deployment, functional checks and recovery remain per-service operations.

## Complete image selection and evidence

The protected collector recomputes coverage from the diff and catalog. The
observed IMAGE parameter can select an additional lane but cannot reduce that
coverage. Every changed recipe, its transitive consumers, and required parents
must appear in the plan.
An explicit image selection cannot omit another affected recipe. Shared-tool or
documentation fallback is a base-image qualification; it is not a claim that the
whole catalog was rebuilt. Both native branches consume the same head/base-bound
plan, with duplicate parents built once per platform.

The input context records effective build parameters even for the first
automatic run, when Jenkins has no ParametersAction. Missing observations cannot
be replaced with current mutable job defaults. This record is not a controller
attestation. Singleton contexts retain schema 1; multi-image contexts use schema
2, which must be adopted by the installed consumers before activation.

Archive the original validated receipts, SBOMs, plan, input context and checksum
manifest. A summary or successful job alone does not prove an enforcing scan.
These artifacts still come from the build domain: acceptance additionally needs
an independent protected controller that cannot be skipped by PR code. The
read-only collector reports that missing boundary and must not manufacture a
successful privileged check.

Dependency PRs use `fix/dependency-*` and target `development`. Configuration
changes alone do not prove that a watcher is enabled or that every catalog
version source is covered. Watcher activation, automatic Ansible execution and
service signing require their own observed runtime acceptance. The existing
Ansible publisher verifies receipts; it is not an Ansible runner or signer.

## Maintenance

Keep this runbook independent of PR numbers, dates and temporary host paths.
Keep operational logs in approved custody. Remove completed manifests from the
tip according to [their lifecycle](../../reconciliation/README.md), preserving
immutable provenance. Retain reusable policy and negative tests, including the
offline evidence contract, until an explicitly reviewed successor replaces them.
