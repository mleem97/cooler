# Publishing Cooler on GitHub

1. Create a dedicated repository with a suitable public name (for this draft: `mleem97/cooler`). Confirm naming/trademark conflicts before publishing. The repository **was not created by this artifact generator**.
2. Push this source as a reviewed initial commit. Configure branch protection, verified maintainer MFA and repository security settings.
3. Review bundled beta scripts, run staged integration tests for supported OS/Docker/Coolify versions and agree on the MIT license.
4. Ensure `.github/workflows/ci.yml` succeeds. Update `VERSION` and `cooler/__init__.py` consistently.
5. Push an annotated `vX.Y.Z` tag corresponding to VERSION. The release workflow checks tag consistency, packages a tar.gz, emits SHA256SUMS, creates build provenance attestation and publishes release assets.
6. Verify published assets/provenance independently:

```bash
# Example after release publishing:
gh release download v0.1.0 --repo OWNER/cooler --pattern 'cooler-*.tar.gz' --pattern SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify cooler-v0.1.0.tar.gz --repo OWNER/cooler
```

7. Install from a **downloaded and verified archive**:

```bash
tar -xzf cooler-v0.1.0.tar.gz
cd cooler-v0.1.0
sudo bash install.sh --system
cooler update --check
```

Use `cooler update --require-attestation` on production hosts with GitHub CLI available. `cooler update` uses `mleem97/cooler` unless `--repo OWNER/REPO` is explicitly supplied. Change DEFAULT_RELEASE_REPO before publication if using another owner. A GitHub release generated from the source branch is not a substitute for an independent security audit. For higher assurance, pin third-party Actions by immutable commit SHA and use a signed SBOM, artifact attestations and release approvals.
