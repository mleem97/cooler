#!/usr/bin/env python3
"""Public-credentials-free live verification of Cooler’s latest stable release.

Run in CI with no GH_TOKEN, GITHUB_TOKEN, gh or privileged credentials.
Downloads release assets and verifies actual Sigstore cryptographic material.
"""
from pathlib import Path
import tempfile

from cooler.updater import (
    DEFAULT_RELEASE_REPO, MAX_ARCHIVE, download, release_info,
    select_assets, _asset, _github_digest, verify_release_bytes,
)
from cooler.provenance import MAX_BUNDLE, verify_release


def main():
    repo = DEFAULT_RELEASE_REPO
    info = release_info(repo)
    tag = info["tag_name"]
    archive, sums, filename = select_assets(info, repo)
    bundle = _asset(info, "provenance.sigstore.jsonl", repo)
    payload = download(archive["browser_download_url"], MAX_ARCHIVE)
    checksums = download(sums["browser_download_url"], 1024 * 1024)
    signed = download(bundle["browser_download_url"], MAX_BUNDLE)
    verify_release_bytes(payload, checksums, archive, sums, filename)
    with tempfile.TemporaryDirectory(prefix="cooler-live-provenance-") as directory:
        root = Path(directory)
        artifact = root / filename
        artifact.write_bytes(payload)
        verify_release(artifact, repo, tag, signed, _github_digest(bundle), root)
    print(f"Verified public release {tag} without a GitHub token or gh")


if __name__ == "__main__":
    main()
