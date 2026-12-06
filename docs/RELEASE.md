# Publishing Cooler on GitHub

The tagged workflow builds a deterministic source archive and a CycloneDX
source inventory, then attests and verifies the exact bytes of **both** before
publication. The SBOM lists source components; it is not an inventory of
installed packages in the `coolify-actionsrunner` container. The SLSA v1.2
Build track uses the `https://slsa.dev/provenance/v1` predicate URI.

1. Require CI, verified maintainers and review for changes to release
   workflows. Protect `main` and restrict release-tag creation; prevent tag
   changes and deletion.
2. Keep `VERSION`, Python package metadata, and the CLI version consistent.
   After reviewing the exact commit and verifying CI, an authorized maintainer
   can create an annotated stable tag `vMAJOR.MINOR.PATCH`. Ordinary PR CI does
   not publish.
3. Review the build, attestation and publication jobs. Build Level conformance
   and runner isolation are not inferred from a green unit-test run.

## Verify the published download

Run in a fresh directory as an unprivileged user. Choose the exact stable tag
from [GitHub Releases](https://github.com/mleem97/cooler/releases/latest).
The example below uses an already trusted GitHub CLI. It is not required by
Cooler itself; the [anonymous bootstrap and updater](#anonymous-update-verification-without-the-github-cli)
do not need a GitHub account.

```bash
(
  set -e
  repo=mleem97/cooler
  tag=v0.7.1 # Replace with the exact stable tag you chose
  gh release download "$tag" --repo "$repo" \
    --pattern "cooler-${tag}.tar.gz" --pattern "cooler-${tag}.sbom.json" \
    --pattern SHA256SUMS --pattern provenance.sigstore.jsonl
  sha256sum --strict -c SHA256SUMS
  for asset in "cooler-${tag}.tar.gz" "cooler-${tag}.sbom.json"; do
    gh attestation verify "$asset" --repo "$repo" \
      --signer-workflow "$repo/.github/workflows/release.yml" \
      --source-ref "refs/tags/$tag" --deny-self-hosted-runners \
      --predicate-type https://slsa.dev/provenance/v1 --bundle provenance.sigstore.jsonl
  done
)
```

Only after both attestations verify, extract the custom archive and run
`bash install.sh --user` from the extracted directory, or use
`sudo bash install.sh --system` if system-wide installation is needed.
`cooler update --check` does not install, and the actual update must verify
provenance before extracting a new release.

## GitHub and Forgejo

Forgejo CI builds a separate candidate for review. It does not publish a
GitHub release and is not a trusted GitHub signing source. Test it on the target
Forgejo instance and configure protected tags before enabling any publication.
See [PUBLISHING.md](PUBLISHING.md).

## Automatic version/tag promotion

The `.github/workflows/release-promotion.yml` workflow reacts to successful
`Cooler CI` / `Static security and supply-chain checks` **push runs on main**.
It checks that **both** completed successfully for the same current main SHA,
that the CLI, package and VERSION agree, and that the version is greater than
any previously published stable version. It creates an annotated, immutable
tag and explicitly dispatches `release.yml` against that tag.

GitHub's GITHUB_TOKEN does not fire a new push workflow when it creates a tag.
The explicit `workflow_dispatch` event is intentional and supported. This
keeps the existing build/attestation source-ref equal to the exact tag.
The dispatcher uses scoped `actions: write` and `contents: write` permissions.
If repository tag protection disallows automated tag creation, it fails and
requires an administrator to configure a suitable release actor; it must not
bypass that protection. No automatic release happens solely on a PR or on a
version string lacking current-main CI success. Manual recovery is possible
through the release-promotion workflow's `workflow_dispatch` on main.

**Initial release:** once this promotion workflow is merged into `main`,
wait for the main CI and security push runs, then verify the release. A valid
release must contain `cooler-vX.Y.Z.tar.gz`, the source SBOM, `SHA256SUMS`,
and `provenance.sigstore.jsonl`. No release tag is needed by hand.

## Idempotent release dispatch

Both the Python CI and security CI emit completion events. After the first
promoter creates an annotated tag and requests `release.yml`, subsequent
promoters for the same tag must **not** dispatch duplicate builds. If the tag
exists but the release failed, use the Actions UI to manually run
`release.yml` at that exact protected tag. This avoids concurrent publishing
of the same version while preserving deliberate recovery.

## Anonymous update verification (without the GitHub CLI)

End-user updates do **not** require `gh` or GitHub credentials. Cooler uses
public GitHub Release metadata to fetch the archive, checksums and
`provenance.sigstore.jsonl`, verifies SHA-256 digests, extracts the matching
SLSA v1 DSSE statement and verifies it using `sigstore-python` with the exact
identity `https://github.com/mleem97/cooler/.github/workflows/release.yml@refs/tags/vX.Y.Z`.
The Sigstore client is installed into a private, pinned virtualenv on the first
verified update; it is not installed system-wide and never reads GitHub tokens.
Public GitHub signing uses Sigstore's public-good trust root. If trust root or
signature verification is unavailable, the update **fails closed**. No
checksum-only fallback is provided. Python 3.11+ with working `venv`/ensurepip is needed for the signed bootstrap
and anonymous updater (on Debian/Ubuntu, install the matching
`pythonX.Y-venv` package). The isolated verifier does not inherit custom proxy
or pip settings; on restricted hosts, verify the release on a separate
trusted machine and preserve the verified archive bytes in transfer.
The maintainer-only examples using `gh release download` above are optional
ways to inspect releases; they are not prerequisites for user updates.
