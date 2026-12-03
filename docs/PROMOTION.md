# Cooler automatic branch and PR promotion

A scheduled GitHub Actions workflow runs only from trusted `main`; it never
checks out, executes or imports candidate PR code while holding a write token.

## Setup

In repository Settings > Actions > General > Workflow permissions, enable
**Allow GitHub Actions to create and approve pull requests**. This setting
cannot be changed by this source repository alone. Add branch protection with
required `Cooler CI` and `Static security and supply-chain checks` checks.
For fully automated branch-to-PR-to-CI, configure a minimally scoped GitHub
App installation token as secret `COOLER_PROMOTION_TOKEN`; GitHub's built-in
`GITHUB_TOKEN` may not trigger a new PR CI run.

## Promotion policy

- Internal branches: `feat/`, `fix/`, `docs/`, `chore/`, `test/`,
  `refactor/`, `perf/`, `ci/`. Unknown/risky changes open **draft PRs**.
- PR auto-promotion is limited to the repository owner and actual
  `dependabot[bot]` PRs. No forks, WIP/drafts, releases, unknown authors,
  or hold/security-review labels.
- Dependabot updates: minor/patch rotations of SHA-pinned GitHub Actions,
  without editing other workflow lines. Major updates and dependency changes
  outside this narrow class require manual review.
- Changes to protected paths (CI, security, installer, auth, Docker,
  provider controllers and infrastructure scripts) always require review.
- Both required workflows must pass on the current exact PR head commit;
  pending, missing and older successful checks do not qualify.
- Changes requested by reviewers block merging. GitHub branch protection
  and merge queues remain authoritative. No admin bypass is used.
- Merges specify the checked SHA, and the branch/base are re-read just before
  mutation. No automatic release tag, host deployment or update.

Preview manually with `python3 scripts/promotion.py`. In a configured runner,
`python3 scripts/promotion.py --apply` requires a GitHub access token with
correct PR and contents permissions. All decisions are logged in Actions.

If the workflow reports GitHub API 403, check repository Actions settings and
token scope. Do not bypass these settings or run untrusted PR code under write
permissions.
