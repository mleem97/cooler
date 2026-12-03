"""Offline Debian/Ubuntu and Trivy maintenance safety tests."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from cooler import nightly
from cooler.cli import parser


class NightlyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "etc").mkdir()
        (self.root / "etc/os-release").write_text('ID="ubuntu"\nVERSION_ID="24.04"\n')

    def test_plan_is_read_only_and_approved_by_hash(self):
        result = nightly.snapshot(self.root)
        self.assertEqual(result["os"], "ubuntu")
        self.assertEqual(len(result["approve"]), 64)
        self.assertEqual(result, nightly.snapshot(self.root))
        self.assertFalse((self.root / "etc/systemd").exists())
        self.assertFalse(result["automatic_docker_rollout"])

    def test_refuse_unsupported_os_and_symlink(self):
        (self.root / "etc/os-release").write_text('ID=fedora\n')
        with self.assertRaises(RuntimeError):
            nightly.snapshot(self.root)
        (self.root / "etc/os-release").write_text('ID=debian\n')
        folder = self.root / "etc/apt/apt.conf.d"
        folder.mkdir(parents=True)
        (folder / "95cooler-security").symlink_to("/etc/shadow")
        with self.assertRaises(PermissionError):
            nightly.snapshot(self.root)

    def test_install_requires_root_and_matching_preview(self):
        with self.assertRaises(PermissionError):
            nightly.install(approve="x" * 64, yes=False, root=self.root, privileged=True)
        with self.assertRaises(PermissionError):
            nightly.install(approve="x" * 64, yes=True, root=self.root, privileged=False)
        with self.assertRaises(RuntimeError):
            nightly.install(approve="x" * 64, yes=True, root=self.root, privileged=True)

    def test_key_must_match_vendor_fingerprint(self):
        key = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nBADKEY\n"
        def fake_runner(args, **kw):
            return subprocess.CompletedProcess(args, 0, "fpr:::::::::BADFINGERPRINT:\n", "")
        with self.assertRaises(RuntimeError):
            nightly.trivy_key(fetch=lambda url: key, runner=fake_runner)

    def test_vendor_primary_fingerprint_can_have_subkey(self):
        key = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nTEST\n"
        def fake_runner(args, **kw):
            if "--import" in args:
                return subprocess.CompletedProcess(args, 0,
                    "pub:::::::::\n"
                    "fpr:::::::::825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F:\n"
                    "sub:::::::::\n"
                    "fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:\n", "")
            out = Path(args[args.index("-o") + 1])
            out.write_bytes(b"mocked binary key")
            return subprocess.CompletedProcess(args, 0, "", "")
        self.assertEqual(nightly.trivy_key(fetch=lambda url: key, runner=fake_runner),
                         b"mocked binary key")

    def test_malformed_trivy_payload_is_not_success(self):
        def fake_runner(args, **kw):
            return subprocess.CompletedProcess(args, 0, '{"Results":{}}', "")
        self.assertEqual(nightly.scan_image("debian:13", runner=fake_runner)["status"],
                         "scan-failed")

    def test_scan_inventory_from_running_and_compose_images(self):
        compose = self.root / "compose.yaml"
        compose.write_text("services: {app: {image: registry.invalid/app:v1}}\n")
        def fake(args, **kw):
            if args[:2] == ["docker", "ps"]:
                stdout = "debian:13\n"
            elif args[:3] == ["docker", "image", "ls"]:
                stdout = "alpine:3.24\n"
            elif args[:2] == ["docker", "compose"]:
                stdout = "registry.invalid/app:v1\n"
            else:
                raise AssertionError(args)
            return subprocess.CompletedProcess(args, 0, stdout, "")
        refs, issues = nightly.discover_images(runner=fake, roots=(str(self.root),))
        self.assertEqual(refs, ["alpine:3.24", "debian:13", "registry.invalid/app:v1"])
        self.assertEqual(issues, [])

    def test_restricted_timer_has_writable_trivy_cache(self):
        self.assertIn('Environment=TRIVY_CACHE_DIR=/var/lib/cooler/trivy-cache', nightly.IMAGE_SERVICE)
        self.assertIn('ReadWritePaths=/var/lib/cooler', nightly.IMAGE_SERVICE)

    def test_scan_reports_without_deployment(self):
        executed = []
        def fake(args, **kw):
            executed.append(args)
            if args[:2] == ["docker", "ps"]:
                stdout = "my/app:1.0\n"
            elif args[:3] == ["docker", "image", "ls"]:
                stdout = ""
            elif args[:2] == ["trivy", "image"]:
                stdout = json.dumps({"Results": [{"Vulnerabilities": [
                    {"Severity": "HIGH"}, {"Severity": "CRITICAL"}]}]})
            else:
                raise AssertionError(args)
            return subprocess.CompletedProcess(args, 0, stdout, "")
        output = self.root / "report.json"
        summary = nightly.nightly_scan(report=output, runner=fake, roots=())
        self.assertEqual((summary["critical"], summary["high"]), (1, 1))
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertTrue(all(x[0] in ("docker", "trivy") for x in executed))

    def test_rollout_needs_fixed_images_and_approval(self):
        old = "ghcr.io/example/app@sha256:" + "a" * 64
        new = "ghcr.io/example/app@sha256:" + "b" * 64
        policy = self.root / "rollout.json"
        entry = {"service_uuid": "service_12345678", "application_uuid": "app_12345678",
                 "current_image": old, "target_image": new,
                 "stateless": True, "backup_verified": True}
        policy.write_text(json.dumps({"schema": 1, "targets": [entry]}))
        plan = nightly.rollout_plan(policy)
        self.assertEqual(len(plan["approve"]), 64)
        with self.assertRaises(PermissionError):
            nightly.rollout_apply(policy, plan["approve"], yes=False)
        entry["target_image"] = "ghcr.io/example/app:latest"
        policy.write_text(json.dumps({"schema": 1, "targets": [entry]}))
        with self.assertRaises(ValueError):
            nightly.rollout_plan(policy)
        entry["target_image"] = new
        entry["stateless"] = False
        policy.write_text(json.dumps({"schema": 1, "targets": [entry]}))
        with self.assertRaises(ValueError):
            nightly.rollout_plan(policy)

    def test_cli_has_nightly_commands(self):
        self.assertEqual(parser().parse_args(["nightly", "scan"]).nightly_command, "scan")
        self.assertEqual(parser().parse_args(["nightly", "plan"]).nightly_command, "plan")


if __name__ == "__main__":
    unittest.main()
