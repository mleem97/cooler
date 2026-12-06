"""Offline preflight tests through Cooler's public bootstrap entry point."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


BOOTSTRAP = Path(__file__).resolve().parents[1] / "scripts/bootstrap.sh"


@unittest.skipIf(os.geteuid() == 0, "user bootstrap deliberately refuses root")
class BootstrapPreflightTests(unittest.TestCase):
    def run_bootstrap(self, ref, python_minor, venv_exit):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "tools"
            tools.mkdir()
            for tool in ("bash", "mktemp", "rm"):
                (tools / tool).symlink_to(shutil.which(tool))
            shims = {
                "python3": """#!/bin/bash
case "$*" in
  "-I -c "*"(3, 10)"*) [[ $PY_MINOR -ge 10 ]] ;;
  "-I -c "*"(3, 11)"*) [[ $PY_MINOR -ge 11 ]] ;;
  "-I -m venv "*) printf '%s\n' venv >>"$TRACE"; exit "$VENV_EXIT" ;;
  *) exit 99 ;;
esac
""",
                "git": '#!/bin/bash\nprintf "%s\\n" git >>"$TRACE"\nexit 42\n',
                "curl": '#!/bin/bash\nprintf "%s\\n" curl >>"$TRACE"\nexit 42\n',
            }
            for cmd, contents in shims.items():
                shim = tools / cmd
                shim.write_text(contents)
                shim.chmod(0o700)
            trace = root / "calls"
            env = {
                "HOME": str(root), "TMPDIR": str(root), "PATH": str(tools),
                "TRACE": str(trace), "PY_MINOR": str(python_minor),
                "VENV_EXIT": str(venv_exit),
            }
            result = subprocess.run(
                ["bash", str(BOOTSTRAP), "--user", "--ref", ref],
                env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertFalse((root / ".local").exists())
            self.assertEqual(list(root.glob("cooler-bootstrap.*")), [])
            return result, trace.read_text().splitlines() if trace.exists() else []

    def test_signed_python_310_rejected_before_network(self):
        result, calls = self.run_bootstrap("latest", 10, 0)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Python 3.11+", result.stderr)
        self.assertEqual(calls, [])

    def test_missing_venv_rejected_before_network(self):
        result, calls = self.run_bootstrap("latest", 11, 1)
        self.assertEqual(result.returncode, 1)
        self.assertIn("pythonX.Y-venv", result.stderr)
        self.assertEqual(calls, ["venv"])

    def test_signed_tag_preflight_runs_before_clone(self):
        result, calls = self.run_bootstrap("v0.7.1", 11, 0)
        self.assertEqual(result.returncode, 42)
        self.assertEqual(calls, ["venv", "git"])

    def test_dev_source_allows_python_310_without_venv(self):
        result, calls = self.run_bootstrap("main", 10, 1)
        self.assertEqual(result.returncode, 42)
        self.assertEqual(calls, ["git"])
