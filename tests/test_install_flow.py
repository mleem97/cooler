# SPDX-License-Identifier: Apache-2.0
"""Installation/UI regression tests: read-only planning and precise failures."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cooler import services, live_ui, cli
from cooler.runtime import Result
from cooler.services import Status


class InstallerRegressions(unittest.TestCase):
    def test_unknown_docker_status_never_triggers_provision(self):
        with patch.object(services, "require_root"), \
             patch.object(services, "status", return_value=Status("coolify-bugsink", "unknown", detail="permission denied")), \
             patch.object(services, "run") as runner:
            with self.assertRaisesRegex(RuntimeError, "Status unbekannt"):
                services.install_service("coolify-bugsink", experimental=True)
            runner.assert_not_called()

    def test_unhealthy_existing_container_is_not_recreated(self):
        state = Status("coolify-bugsink", "running", "unhealthy", True)
        with patch.object(services, "require_root"), \
             patch.object(services, "status", return_value=state), \
             patch.object(services, "run") as runner:
            with self.assertRaisesRegex(RuntimeError, "bereits vorhanden"):
                services.install_service("coolify-bugsink", experimental=True)
            runner.assert_not_called()

    def test_successful_legacy_script_without_container_is_failure(self):
        missing = Status("coolify-bugsink", "missing")
        with patch.object(services, "require_root"), \
             patch.object(services, "status", side_effect=[missing, missing]), \
             patch.object(services, "run", return_value=Result(0, "success", "")):
            with self.assertRaisesRegex(RuntimeError, "nicht nachweisbar"):
                services.install_service("coolify-bugsink", experimental=True)

    def test_healthy_installer_result_is_not_false_positive(self):
        missing = Status("coolify-bugsink", "missing")
        ready = Status("coolify-bugsink", "running", "healthy", True)
        with patch.object(services, "require_root"), \
             patch.object(services, "status", side_effect=[missing, ready]), \
             patch.object(services, "run", return_value=Result(0, "started", "")):
            out = services.install_service("coolify-bugsink", experimental=True)
            self.assertIn("installiert und aktiv", out)

    def test_live_install_routes_all_catalog_modules_via_wizard(self):
        self.assertEqual(live_ui.installable_module("coolify-bugsink"), "bugsink")
        self.assertEqual(live_ui.installable_module("coolify-proxy-crowdsec"), "edge")
        self.assertEqual(live_ui.installable_module("coolify-grafana"), "grafana")
        self.assertEqual(live_ui.installable_module("coolify-actionsrunner"), "actionsrunner")
        self.assertIsNone(live_ui.installable_module("coolify-db"))
        self.assertIsNone(live_ui.installable_module("unknown-user-container"))

    def test_visible_errors_redact_sensitive_tokens(self):
        output = live_ui.safe_error(RuntimeError("token=supersecret password=anothersecret"))
        self.assertNotIn("supersecret", output)
        self.assertNotIn("anothersecret", output)
        self.assertIn("[redacted]", output)
        self.assertIn("RuntimeError", output)

    def test_cli_accepts_coolify_one_click_service_names(self):
        parsed = cli.parser().parse_args(["service", "install", "coolify-grafana",
                                          "--config", "/tmp/setup.json",
                                          "--approve", "a" * 64, "--yes"])
        self.assertEqual(parsed.name, "coolify-grafana")
        self.assertEqual(parsed.approve, "a" * 64)

    def test_missing_setup_configuration_is_actionable(self):
        with tempfile.TemporaryDirectory() as d:
            result = cli.main(["service", "install", "coolify-grafana",
                               "--config", str(Path(d) / "missing.json")])
        self.assertEqual(result, 1)


if __name__ == "__main__":
    unittest.main()
