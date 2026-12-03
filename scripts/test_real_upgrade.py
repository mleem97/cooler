#!/usr/bin/env python3
"""Real end-to-end user-install -> signed Cooler upgrade, no GitHub credentials.

Runs on an isolated CI runner, not on a production host.
The initial public v0.5.2 artifact is SHA256-pinned and its archive layout is
validated before extraction. No GH_TOKEN or GITHUB_TOKEN reaches the updater.
"""
from pathlib import Path
import hashlib
import os
import subprocess
import sys
import tempfile

from cooler.updater import download, extract_verified_archive, MAX_ARCHIVE

BASE_TAG = "v0.5.2"
BASE_SHA256 = "94fdef77a6b74792701733e197e6cfb66418fffada067d65afe5b9540899a33d"
EXPECTED_MIN = (0, 6, 0)
BASE_URL = "https://github.com/mleem97/cooler/releases/download/" + BASE_TAG


def main():
    blob = download(f"{BASE_URL}/cooler-{BASE_TAG}.tar.gz", MAX_ARCHIVE)
    digest = hashlib.sha256(blob).hexdigest()
    if digest != BASE_SHA256:
        raise RuntimeError("Pinned historic release archive digest changed")
    with tempfile.TemporaryDirectory(prefix="cooler-upgrade-e2e-") as directory:
        root = Path(directory)
        checkout = root / "source"
        checkout.mkdir(mode=0o700)
        release = extract_verified_archive(blob, checkout, BASE_TAG)
        home = root / "user"
        home.mkdir(mode=0o700)
        environment = os.environ.copy()
        for key in ("GH_TOKEN", "GITHUB_TOKEN", "GIT_ASKPASS", "GIT_CONFIG_COUNT"):
            environment.pop(key, None)
        environment["HOME"] = str(home)
        environment["PATH"] = str(home / ".local/bin") + os.pathsep + environment.get("PATH", "")
        install = subprocess.run(
            ["bash", str(release / "install.sh"), "--user"],
            text=True, capture_output=True, timeout=100, env=environment,
        )
        if install.returncode:
            raise RuntimeError("Baseline user installation failed: " + install.stderr[-900:])
        cooler = home / ".local/bin/cooler"
        before = subprocess.run([str(cooler), "version"], text=True, capture_output=True,
                                timeout=15, env=environment)
        if before.returncode or "0.5.2" not in before.stdout:
            raise RuntimeError("Old installed version unavailable")
        result = subprocess.run([str(cooler), "update"], text=True,
                                capture_output=True, timeout=360, env=environment)
        if result.returncode:
            raise RuntimeError(
                "Real anonymous Cooler update failed: " + (result.stderr or result.stdout)[-2200:]
            )
        after = subprocess.run([str(cooler), "version"], text=True, capture_output=True,
                               timeout=15, env=environment)
        if after.returncode:
            raise RuntimeError("New installed Cooler executable did not start")
        output = after.stdout.strip().partition(" ")[-1]
        version = tuple(int(item) for item in output.split("."))
        if version < EXPECTED_MIN:
            raise RuntimeError("Updater did not reach minimum signed stable release")
        print(f"Verified real public update without GitHub credentials: 0.5.2 -> {output}")


if __name__ == "__main__":
    main()
