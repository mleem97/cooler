# SPDX-License-Identifier: Apache-2.0
"""Setup safety regression tests, no network/host mutations."""
import json
from pathlib import Path
import tempfile
import unittest

from cooler import setup
from cooler.runtime import Result
from cooler.services import Status


class FakeCLI:
    def __init__(self, resources=None):
        self.resources = resources if resources is not None else []
        self.calls = []
        self.fail_list = False
        self.fail_create = False

    def __call__(self, argv, *, timeout=10):
        self.calls.append(argv)
        if argv[-2:] == ["service", "list"]:
            return Result(124, "", "offline") if self.fail_list else Result(0, json.dumps(self.resources), "")
        if argv[-2:] == ["app", "list"]:
            return Result(124, "", "offline") if self.fail_list else Result(0, json.dumps(getattr(self, "applications", [])), "")
        if argv[-3:] == ["service", "create", "--list-types"]:
            return Result(0, json.dumps(["authentik", "infisical", "grafana", "loki"]), "")
        if len(argv) >= 3 and argv[-3:-1] == ["service", "get"]:
            if not self.resources:
                return Result(1, "", "not found")
            return Result(0, json.dumps(self.resources[-1]), "")
        if "create" in argv:
            if self.fail_create:
                return Result(124, "", "timeout")
            name = argv[argv.index("--name") + 1] if "--name" in argv else "unnamed"
            kind = argv[argv.index("create") + 1]
            record = {"uuid": "example-0001", "name": name,
                      "service_type": kind, "status": "starting"}
            self.resources.append(record)
            return Result(0, json.dumps(record), "")
        raise AssertionError(argv)


def configuration(*enabled):
    conf = setup.sample_config()
    conf["coolify"].update(context="test-context", project_uuid="project-123456", server_uuid="server-123456")
    for name in conf["modules"]:
        conf["modules"][name]["enabled"] = name in enabled
        if name in enabled and setup.CATALOG[name].driver == "coolify":
            conf["modules"][name]["template_type"] = name
    return conf


class SetupTests(unittest.TestCase):
    def test_real_upstream_human_readable_one_click_types(self):
        """The official Coolify CLI emits text even with --format json."""
        conf = configuration("grafana")
        upstream = ("Available one-click service types:\n\n"
                    "  authentik\n"
                    "  grafana\n"
                    "  grafana-with-postgresql\n"
                    "  appwrite\n"
                    "  supabase\n\n")
        cli = lambda argv, *, timeout=10: Result(0, upstream, "")
        self.assertEqual(
            setup.available_types(conf, executor=cli),
            {"authentik", "grafana", "grafana-with-postgresql", "appwrite", "supabase"},
        )
        self.assertNotIn("infisical", setup.available_types(conf, executor=cli))

    def test_unrecognized_or_error_text_never_authorizes_one_click(self):
        conf = configuration("grafana")
        for text in ("Error: unauthorized\\ngrafana", "grafana", 
                     "Available one-click service types:\ngrafana", 
                     "Available one-click service types:\n  grafana\nERROR unavailable"):
            fake = lambda argv, *, timeout=10: Result(0, text, "")
            if text == "Available one-click service types:\n  grafana\nERROR unavailable":
                self.assertEqual(setup.available_types(conf, executor=fake), {"grafana"})
            else:
                self.assertEqual(setup.available_types(conf, executor=fake), set())
        fake = lambda argv, *, timeout=10: Result(1, "Available one-click service types:\n  grafana", "failure")
        self.assertEqual(setup.available_types(conf, executor=fake), set())

    def test_existing_coolify_app_prevents_duplicate_service(self):
        conf = configuration("grafana")
        cli = FakeCLI()
        cli.applications = [{"name": "coolify-grafana",
                             "uuid": "app-existing-0001", "status": "running"}]
        steps = setup.build_plan(conf, ("grafana",), executor=cli)
        self.assertEqual(steps[0].action, "review")
        self.assertEqual(steps[0].state, "existing")
        self.assertEqual(steps[0].before["kind"], "coolify-application")
        results = setup.apply(conf, ("grafana",), setup.plan_digest(steps),
                              approved=True, executor=cli)
        self.assertIn("unchanged", results[0])
        self.assertFalse(any("create" in x and "--list-types" not in x for x in cli.calls))

    def test_app_inventory_failure_refuses_duplicate_installs(self):
        conf = configuration("grafana")
        class AppListFailure(FakeCLI):
            def __call__(self, argv, *, timeout=10):
                if argv[-2:] == ["app", "list"]:
                    return Result(124, "", "offline")
                return super().__call__(argv, timeout=timeout)
        cli = AppListFailure()
        with self.assertRaisesRegex(RuntimeError, "inventory"):
            setup.build_plan(conf, ("grafana",), executor=cli)
        self.assertFalse(any("create" in x and "--list-types" not in x for x in cli.calls))

    def test_module_inventory(self):
        for name in ("edge", "bugsink", "wazuh", "actionsrunner", "authentik", "infisical",
                     "grafana", "loki", "victoriametrics", "falco", "trivy", "backup"):
            self.assertIn(name, setup.CATALOG)

    def test_missing_one_click_service_requires_exact_plan_hash(self):
        conf, cli = configuration("grafana"), FakeCLI()
        steps = setup.build_plan(conf, ("grafana",), executor=cli)
        self.assertEqual(steps[0].action, "install")
        with self.assertRaises(PermissionError):
            setup.apply(conf, ("grafana",), setup.plan_digest(steps), approved=False, executor=cli)
        with self.assertRaises(RuntimeError):
            setup.apply(conf, ("grafana",), "f" * 64, approved=True, executor=cli)
        result = setup.apply(conf, ("grafana",), setup.plan_digest(steps), approved=True, executor=cli)
        self.assertIn("created Coolify service", result[0])
        calls = [x for x in cli.calls if "create" in x and "--list-types" not in x]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:5], ["coolify", "--context", "test-context", "--format", "json"])
        self.assertIn("--instant-deploy", calls[0])

    def test_changed_inventory_after_preview_prevents_mutation(self):
        conf, cli = configuration("grafana"), FakeCLI()
        digest = setup.plan_digest(setup.build_plan(conf, ("grafana",), executor=cli))
        cli.resources = [{"name": "coolify-grafana", "service_type": "grafana"}]
        with self.assertRaises(RuntimeError):
            setup.apply(conf, ("grafana",), digest, approved=True, executor=cli)
        self.assertFalse(any("create" in x and "--list-types" not in x for x in cli.calls))

    def test_existing_service_no_overwrite(self):
        conf = configuration("grafana")
        cli = FakeCLI([{"name": "coolify-grafana", "service_type": "grafana"}])
        steps = setup.build_plan(conf, ("grafana",), executor=cli)
        self.assertEqual(steps[0].action, "keep")
        out = setup.apply(conf, ("grafana",), setup.plan_digest(steps), approved=True, executor=cli)
        self.assertIn("unchanged", out[0])
        self.assertFalse(any("create" in x and "--list-types" not in x for x in cli.calls))

    def test_type_mismatch_needs_review(self):
        cli = FakeCLI([{"name": "coolify-grafana", "service_type": "unexpected"}])
        steps = setup.build_plan(configuration("grafana"), ("grafana",), executor=cli)
        self.assertEqual(steps[0].action, "review")
        self.assertIn("--- actual", setup.display(steps))

    def test_remote_inventory_failure_fail_closed(self):
        cli = FakeCLI()
        cli.fail_list = True
        with self.assertRaises(RuntimeError):
            setup.build_plan(configuration("grafana"), ("grafana",), executor=cli)
        self.assertFalse(any("create" in x and "--list-types" not in x for x in cli.calls))

    def test_unsupported_template_blocks(self):
        conf, cli = configuration("victoriametrics"), FakeCLI()
        step = setup.build_plan(conf, ("victoriametrics",), executor=cli)[0]
        self.assertEqual(step.action, "blocked")

    def test_host_security_agents_not_started_as_app_containers(self):
        cli = FakeCLI()
        conf = configuration("grafana", "edge", "wazuh")
        local = lambda name: Status(name, "missing", "unknown", False)
        steps = setup.build_plan(conf, ("edge", "wazuh", "grafana"), executor=cli, local_status=local)
        self.assertEqual([x.action for x in steps], ["manual", "manual", "install"])
        results = setup.apply(conf, ("edge", "wazuh", "grafana"), setup.plan_digest(steps),
                              approved=True, executor=cli, local_status=local)
        self.assertEqual(sum("created Coolify service" in x for x in results), 1)

    def test_ambiguous_failed_create_never_retries(self):
        cli = FakeCLI()
        conf = configuration("grafana")
        digest = setup.plan_digest(setup.build_plan(conf, ("grafana",), executor=cli))
        cli.fail_create = True
        with self.assertRaisesRegex(RuntimeError, "status uncertain"):
            setup.apply(conf, ("grafana",), digest, approved=True, executor=cli)
        self.assertEqual(sum("create" in x and "--list-types" not in x for x in cli.calls), 1)


    def test_created_service_needs_very_specific_verified_uuid(self):
        conf = configuration("grafana")
        class BadCreate(FakeCLI):
            def __call__(self, argv, *, timeout=10):
                if "create" in argv and "--list-types" not in argv:
                    return Result(0, "not-json", "")
                return super().__call__(argv, timeout=timeout)
        fake = BadCreate()
        steps = setup.build_plan(conf, ("grafana",), executor=fake)
        with self.assertRaisesRegex(RuntimeError, "may already exist"):
            setup.apply(conf, ("grafana",), setup.plan_digest(steps),
                        approved=True, executor=fake)

    def test_types_support_service_type_and_slug(self):
        conf = configuration("grafana")
        def fake(argv, *, timeout=10):
            return Result(0, json.dumps([
                {"service_type": "grafana"},
                {"slug": "infisical"},
                {"name": "loki"},
                {"name": "bad;touch /tmp/a"},
            ]), "")
        self.assertEqual(setup.available_types(conf, executor=fake),
                         {"grafana", "infisical", "loki"})

    def test_secret_keys_and_injection_rejected(self):
        conf = configuration("grafana")
        conf["modules"]["grafana"]["template_type"] = "evil;echo x"
        with self.assertRaises(ValueError):
            setup._config(conf)
        conf = configuration("grafana")
        conf["modules"]["grafana"]["token"] = "accidental"
        with self.assertRaises(ValueError):
            setup._config(conf)

    def test_specialized_host_install_requires_separate_preview(self):
        conf = configuration("edge", "wazuh")
        fake_status = lambda name: Status(name, "missing", "unknown", False)
        regular = setup.build_plan(conf, ("edge", "wazuh"), local_status=fake_status)
        self.assertEqual([x.action for x in regular], ["manual", "manual"])
        special = setup.build_plan(conf, ("edge", "wazuh"), local_status=fake_status, experimental_host=True)
        self.assertEqual([x.action for x in special], ["install-specialized", "blocked"])
        conf["specialized"]["wazuh_manager"] = "wazuh.example.internal"
        enabled = setup.build_plan(conf, ("edge", "wazuh"), local_status=fake_status, experimental_host=True)
        self.assertEqual(enabled[1].action, "install-specialized")
        self.assertNotEqual(setup.plan_digest(enabled), setup.plan_digest(regular))

    def test_specialized_installer_never_runs_without_opt_in(self):
        from unittest.mock import patch
        conf = configuration("edge")
        fake_status = lambda name: Status(name, "missing", "unknown", False)
        with patch("cooler.services.install_service", return_value="installed") as install:
            normal = setup.build_plan(conf, ("edge",), local_status=fake_status)
            setup.apply(conf, ("edge",), setup.plan_digest(normal), approved=True, local_status=fake_status)
            install.assert_not_called()
            selected = setup.build_plan(conf, ("edge",), local_status=fake_status, experimental_host=True)
            out = setup.apply(conf, ("edge",), setup.plan_digest(selected), approved=True,
                              local_status=fake_status, experimental_host=True)
            self.assertEqual(out, ["installed"])
            install.assert_called_once_with("coolify-proxy", manager=None, experimental=True)

    def test_config_approval_symlink_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "setup.json"
            conf = configuration("grafana")
            with self.assertRaises(PermissionError):
                setup.save_config(path, conf, approved=False)
            setup.save_config(path, conf, approved=True)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(setup.read_config(path), conf)
            link = Path(tmp) / "link.json"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                setup.read_config(link)
