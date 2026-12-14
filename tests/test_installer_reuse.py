# SPDX-License-Identifier: Apache-2.0
"""Exercise the real installer with offline packages and a temporary HOME."""
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"
ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine())


@unittest.skipUnless(platform.system() == "Linux" and ARCH and hasattr(os, "geteuid")
                     and os.geteuid() != 0 and shutil.which("bash"), "requires non-root Linux")
class InstallReuseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.source = self.package("source", native=False)
        self.release = self.package("release", native=True)
        self.active = self.home / ".local/share/cooler/current"
        self.wrapper = self.home / ".local/bin/cooler"

    def package(self, name, native):
        root = self.root / name
        root.mkdir()
        shutil.copyfile(INSTALLER, root / "install.sh")
        for folder in ("cooler", "legacy", "systemd", "docs", "examples", "deploy"):
            (root / folder).mkdir()
        for filename in ("LICENSE", "NOTICE", "README.md", "AGENTS.md", "SECURITY.md", "CHANGELOG.md",
                         "legacy/setup-coolify-proxy.sh", "legacy/install-observability.sh",
                         "cooler/cli.py", "cooler/__init__.py", "cooler/setup.py"):
            (root / filename).write_text("", encoding="utf-8")
        (root / "VERSION").write_text("0.7.1\n", encoding="utf-8")
        (root / "launcher.py").write_text(
            "import sys\nif sys.argv[1] == 'version': print('cooler 0.7.1')\n", encoding="utf-8"
        )
        if native:
            (root / "bin").mkdir()
            (root / "bin" / f"cooler-tui-linux-{ARCH}").write_text(
                "#!/bin/sh\necho cooler-tui 0.7.1\n", encoding="utf-8"
            )
        return root

    def install(self, package):
        return subprocess.run(["bash", str(package / "install.sh"), "--user"],
                              env={"HOME": str(self.home), "PATH": os.defpath},
                              text=True, capture_output=True, timeout=30)

    def test_refuses_source_to_packaged_reuse_without_switching(self):
        self.assertEqual(self.install(self.source).returncode, 0)
        before = (self.active.readlink(), self.wrapper.read_bytes())
        result = self.install(self.release)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("verified native TUI", result.stderr)
        self.assertEqual((self.active.readlink(), self.wrapper.read_bytes()), before)
        self.assertFalse((self.active / "bin/cooler-tui").exists())

    def test_fresh_release_and_complete_reuse(self):
        for _ in range(2):
            run = self.install(self.release)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertTrue(os.access(self.active / "bin/cooler-tui", os.X_OK))

    def test_refuses_different_tui_even_if_it_claims_the_same_version(self):
        self.assertEqual(self.install(self.release).returncode, 0)
        binary = self.active / "bin/cooler-tui"
        changed = binary.read_bytes() + b"# different payload\n"
        binary.write_bytes(changed)
        result = self.install(self.release)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("verified native TUI", result.stderr)
        self.assertEqual(binary.read_bytes(), changed)
