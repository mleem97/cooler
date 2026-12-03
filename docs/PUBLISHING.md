# Repository publishing checklist

This distribution is repository-ready; it is **not** pushed, deployed or
released by the artifact generator. No `mleem97/cooler` repo existed at the
last live lookup. Do not assume GitHub URL works until the repository is made.

1. Review `LICENSE`, `NOTICE`, bundled legacy sources, naming/trademark risks.
   The project uses Apache-2.0; third-party dependencies keep their licenses.
2. Create public GitHub (and optionally Forgejo) repo. Publish `main` by an
   authorized maintainer. Enable private security advisories and 2FA.
3. Protect `main` and `v*` tags, require reviewed PRs and passing CI/security
   checks, restrict workflow file edits and self-hosted runner privileges.
4. Check the `DEFAULT_RELEASE_REPO` in `cooler/__init__.py` matches your repo.
5. Run `python3 scripts/self_check.py` and review findings from Bandit, Ruff,
   Shellcheck; test in staging. Never reuse developer secrets on CI runners.
6. Push signed annotated `vX.Y.Z` tag after CI succeeds. GitHub release
   workflow builds archive+SHA256SUMS, records attestation, publishes stable
   assets; `cooler update --require-attestation` needs `gh` CLI for verification.
7. On Forgejo, `.forgejo/workflows/release-build.yml` creates a **workflow
   artifact only**. Manual review/signing/publication is still required. Its
   runner must provide the `docker` label and permit source checkout. Forgejo
   Actions are similar to, but not exactly compatible with, GitHub Actions.
8. Confirm users can install from the published archive and rollback. Do not
   advertise "certified OWASP/CIS compliant" or "safe native multi-team host
   sharing" because neither is true of this software.

Example import after creating a remote repository:

```bash
git init -b main
git add .
git commit -m 'feat: initial Cooler Apache-2.0 public beta'
git remote add origin https://github.com/OWNER/cooler.git
git push -u origin main
```

The repository owner must replace OWNER and authorize the GitHub operations.

## Publishing newer source to an existing GitHub repository

When upgrading an existing public v0.1.0 repository to the newer development
preview, **do not force-push main**. Run `bash scripts/publish-github-pr.sh --yes`
on a workstation with authenticated `git` and `gh`; it runs local checks, builds
a clean distributable archive, clones `mleem97/cooler`, opens a new feature
branch and creates a pull request. The script is intentionally not invoked by
installation or auto-update. Merge after CI and maintainer review. A stable
GitHub release is created only after the release tag workflow succeeds.
