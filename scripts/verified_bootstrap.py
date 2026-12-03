#!/usr/bin/env python3
"""Verify and install a published Cooler release without gh or GitHub credentials.

Called by the public bootstrap after cloning an explicit stable tag. The
downloaded archive is checked against public GitHub digests (if accessible),
SHA256SUMS, and the Sigstore/SLSA workflow attestation before extraction or
executing the shipped install.sh. No checksum-only fallback is permitted.
"""
from pathlib import Path
import hashlib
import os
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cooler.updater import (
    DEFAULT_RELEASE_REPO, MAX_ARCHIVE, UpdateError, _asset, _github_digest,
    anonymous_release_info, download, extract_verified_archive, release_info,
    select_assets, verify_public_checksum, verify_release_bytes, version_parts,
)
from cooler.provenance import MAX_BUNDLE, verify_release


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: verified_bootstrap.py vMAJOR.MINOR.PATCH system|user")
    tag, mode = sys.argv[1:]
    if mode not in ("system", "user") or not tag.startswith("v"):
        raise SystemExit("Invalid installation target")
    version_parts(tag)
    if (ROOT / "VERSION").read_text().strip() != tag[1:]:
        raise SystemExit("Source checkout version differs from requested release")
    if mode == "system" and os.geteuid() != 0:
        raise SystemExit("System installation requires root")
    if mode == "user" and os.geteuid() == 0:
        raise SystemExit("User installation must not run as root")
    try:
        info = release_info(DEFAULT_RELEASE_REPO)
    except UpdateError as exc:
        if "HTTP Error 403" not in str(exc) and "HTTP Error 429" not in str(exc):
            raise
        info = anonymous_release_info(DEFAULT_RELEASE_REPO)
    if info["tag_name"] != tag:
        # Exact older stable releases can still be fetched without accepting
        # a redirect or unsigned arbitrary URL; check public Sigstore identity.
        info = {
            "tag_name": tag,
            "_anonymous_no_api": True,
            "assets": [
                {"name": file,
                 "browser_download_url":
                    f"https://github.com/{DEFAULT_RELEASE_REPO}/releases/download/{tag}/{file}"}
                for file in (f"cooler-{tag}.tar.gz", "SHA256SUMS", "provenance.sigstore.jsonl")
            ],
        }
    archive, sums, filename = select_assets(info, DEFAULT_RELEASE_REPO)
    attestation = _asset(info, "provenance.sigstore.jsonl", DEFAULT_RELEASE_REPO)
    data = download(archive["browser_download_url"], MAX_ARCHIVE)
    checks = download(sums["browser_download_url"], 1024 * 1024)
    signed = download(attestation["browser_download_url"], MAX_BUNDLE)
    if info.get("_anonymous_no_api"):
        verify_public_checksum(data, checks, filename)
        signed_digest = hashlib.sha256(signed).hexdigest()
    else:
        verify_release_bytes(data, checks, archive, sums, filename)
        signed_digest = _github_digest(attestation)
    with tempfile.TemporaryDirectory(prefix="cooler-signed-bootstrap-") as directory:
        root = Path(directory)
        file = root / filename
        file.write_bytes(data)
        verify_release(file, DEFAULT_RELEASE_REPO, tag, signed, signed_digest, root)
        release = extract_verified_archive(data, root, tag)
        chosen = release / "bin"
        if not (chosen / "cooler-tui-linux-amd64").is_file() or not (chosen / "cooler-tui-linux-arm64").is_file():
            raise UpdateError("Signed release lacks required native Linux UI binaries")
        result = subprocess.run(
            ["bash", str(release / "install.sh"), "--" + mode],
            check=False, text=True, capture_output=True, timeout=180,
        )
        if result.returncode:
            raise UpdateError("Verified release installer failed: " +
                              (result.stderr or result.stdout)[-1200:])
    print(f"Installed signature-verified Cooler {tag} with native Go TUI.")


if __name__ == "__main__":
    main()
