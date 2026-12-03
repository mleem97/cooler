#!/usr/bin/env python3
"""Anonymous integration verification of the known public v0.5.1 release.

The digest is independently pinned in this CI fixture, so the test makes
zero calls to GitHub's rate-limited Release API and passes no GitHub credentials.
"""
from pathlib import Path
import hashlib
import tempfile

from cooler.updater import MAX_ARCHIVE, download
from cooler.provenance import MAX_BUNDLE, verify_release

REPO = "mleem97/cooler"
TAG = "v0.5.1"
ARCHIVE_SHA256 = "b579572e8509763081ed4ce309702bceddced2e78639fd3ee45d8b50f895b6f6"
BUNDLE_SHA256 = "c7af4c38f76c66a6e70f9be2c51d81ea344e5f432e600e07f34b271ed66a3381"


def main():
    archive = f"cooler-{TAG}.tar.gz"
    base = f"https://github.com/{REPO}/releases/download/{TAG}/"
    payload = download(base + archive, MAX_ARCHIVE)
    signed = download(base + "provenance.sigstore.jsonl", MAX_BUNDLE)
    if hashlib.sha256(payload).hexdigest() != ARCHIVE_SHA256:
        raise RuntimeError("Published archive does not match pinned release digest")
    if hashlib.sha256(signed).hexdigest() != BUNDLE_SHA256:
        raise RuntimeError("Published attestation does not match pinned release digest")
    with tempfile.TemporaryDirectory(prefix="cooler-live-provenance-") as directory:
        root = Path(directory)
        artifact = root / archive
        artifact.write_bytes(payload)
        verify_release(artifact, REPO, TAG, signed, BUNDLE_SHA256, root)
    print(f"Verified published {TAG} without GitHub API, gh or a GitHub token")


if __name__ == "__main__":
    main()
