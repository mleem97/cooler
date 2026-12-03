# Releasing Cooler

The implementation follows [SLSA v1.2](https://slsa.dev/spec/v1.2/)'s Build track
and emits the [SLSA Provenance v1 predicate](https://slsa.dev/provenance/v1).
The specification version and the predicate URI are intentionally different.

## Release path

1. Configure reviewed, protected `main` and a protected `v*` tag ruleset.
   Only release maintainers should be allowed to create tags. Prevent updates
   and deletions of release tags. Require checks and review for workflows.
   These settings are operator prerequisites, not set by the workflow.
2. Check that release tests pass. Keep `VERSION`, `pyproject.toml`, and
   `cooler/__init__.py` consistent. Tag a reviewed commit reachable from `main`
   with `vMAJOR.MINOR.PATCH`. The workflow refuses mismatched tags or versions.
3. A GitHub-hosted job tests, packages and opens the archive. A separate job
   attests those exact bytes with GitHub's OIDC signing. The publishing job
   does not run artifact code. It verifies the tag, SHA-256, signer workflow,
   hosted runner policy and predicate against the bundle before publishing.
   No tag or release is created by a pull request.
4. Independently validate the first real tagged run and confirm the published
   archive and bundle. For example, on a host with a current GitHub CLI:

```bash
tag=v0.1.0
repo=mleem97/cooler
gh release download "$tag" --repo "$repo" --pattern 'cooler-*.tar.gz' \
  --pattern SHA256SUMS --pattern provenance.sigstore.jsonl
sha256sum --strict --check SHA256SUMS
gh attestation verify "cooler-${tag}.tar.gz" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners \
  --predicate-type https://slsa.dev/provenance/v1 --bundle provenance.sigstore.jsonl
tar -xzf "cooler-${tag}.tar.gz"
cd "cooler-${tag}"
sudo bash install.sh --system
```

`cooler update` checks the same repository, signer workflow, source tag,
provenance type and hosted runner policy before it extracts or runs the
installer. It requires a current, appropriately authenticated GitHub CLI
available to the updating user (including root for a system installation).
An old release without matching provenance cannot be installed by the updater.
`cooler update --check` still checks for a newer version without installing.
A fork needs its own review, release workflow, and explicit trust configuration.

## Scope of the assurance

This is a **Build L2 design**, pending a verified hosted release. It does not
claim Build L3, Source track conformance, or certification. Separating jobs
does not by itself establish the isolation and unforgeability required for L3.
For L3, qualify the build platform and use a separately controlled reusable
build-and-attest workflow with enforced isolation; prove the checks against a
published artifact. No separate publisher is enabled in Forgejo. Forgejo
provides read-only CI using the runner-label contract in its workflow; a
mirror's CI artifact is not a trusted Cooler release.
