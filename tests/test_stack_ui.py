# SPDX-License-Identifier: Apache-2.0
"""No remote provisioning or host changes during stack UI tests."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cooler import cli, setup, stack
from cooler.services import Status
from cooler.runtime import Result


class StackCatalogTests(unittest.TestCase):
    def test_all_modules_have_separate_coolify_app_cards(self):
        names = {x["name"] for x in stack.overview(Path("/tmp/non-existent-cooler-stack-test.json"))["items"]}
        for service in ("coolify-authentik", "coolify-infisical", "coolify-grafana",
                        "coolify-loki", "coolify-victoriametrics",
                        "coolify-alertmanager", "coolify-actionsrunner",
                        "coolify-wazuh", "coolify-falco", "coolify-bugsink"):
            self.assertIn(service, names)

    def test_existing_is_reviewed_not_reinstalled(self):
        with tempfile.TemporaryDirectory() as d:
            config = Path(d) / "setup.json"
            conf = setup.sample_config()
            for item in conf["modules"].values():
                item["enabled"] = False
            conf["modules"]["grafana"].update(enabled=True, template_type="grafana")
            conf["coolify"].update(context="isolated-test",
                                    project_uuid="project-123456", server_uuid="server-123456")
            setup.save_config(config, conf, approved=True)
            data = [
                {"name":"coolify-grafana", "service_type":"grafana",
                 "status":"running", "fqdn":"https://grafana.example.test"}
            ]
            def executor(argv, *, timeout=10):
                if argv[-2:] == ["service","list"]:
                    return Result(0, json.dumps(data), "")
                if argv[-2:] == ["app","list"]:
                    return Result(0, "[]", "")
                if argv[-3:] == ["service","create","--list-types"]:
                    return Result(0, json.dumps(["grafana"]), "")
                raise AssertionError(argv)
            original = setup.build_plan
            def build(conf, mods, **kw):
                kw["executor"] = executor
                return original(conf, mods, **kw)
            with patch.object(stack.setup, "build_plan", side_effect=build):
                result = stack.overview(config, module="grafana")
            self.assertEqual(result["items"][0]["action"],"keep")
            self.assertEqual(result["items"][0]["state"],"existing")
            self.assertTrue(result["items"][0]["recommendations"])

    def test_uncertain_inventory_is_never_called_missing(self):
        with tempfile.TemporaryDirectory() as d:
            config = Path(d) / "setup.json"
            conf = setup.sample_config()
            for item in conf["modules"].values(): item["enabled"] = False
            conf["modules"]["grafana"].update(enabled=True, template_type="grafana")
            setup.save_config(config,conf,approved=True)
            with patch.object(stack.setup, "build_plan", side_effect=RuntimeError("remote unavailable")):
                overview = stack.overview(config,module="grafana")
            item = overview["items"][0]
            self.assertEqual(item["state"],"unknown")
            self.assertEqual(item["action"],"blocked")

    def test_missing_configuration_stays_readonly(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td)/"does-not-exist.json"
            result = stack.overview(missing)
            self.assertFalse(result["configured"])
            self.assertFalse(missing.exists())

    def test_preview_hash_and_atomic_save(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/"setup.json"
            changes = {"context":"my-context","project_uuid":"project-123456",
                       "server_uuid":"server-123456","template_type":"grafana"}
            plan = stack.config_plan(path,"grafana",changes)
            self.assertFalse(path.exists())
            with self.assertRaises(PermissionError):
                stack.config_apply(path,"grafana",changes,plan["fingerprint"],yes=False)
            with self.assertRaises(RuntimeError):
                stack.config_apply(path,"grafana",changes,"0"*64,yes=True)
            stack.config_apply(path,"grafana",changes,plan["fingerprint"],yes=True)
            self.assertTrue(path.exists())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            result=setup.read_config(path)
            self.assertTrue(result["modules"]["grafana"]["enabled"])
            self.assertFalse(result["modules"]["loki"]["enabled"])

    def test_config_approval_cannot_survive_external_change(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"setup.json"
            changes={"context":"my-context"}
            plan=stack.config_plan(path,"grafana",changes)
            path.write_text("{}")
            with self.assertRaises((ValueError,RuntimeError)):
                stack.config_apply(path,"grafana",changes,plan["fingerprint"],yes=True)

    def test_cannot_inject_secret_or_unknown_field(self):
        conf=setup.sample_config()
        with self.assertRaises(ValueError):
            stack._patch(conf,"grafana",{"password":"inline-secret"})
        with self.assertRaises(ValueError):
            stack._patch(conf,"grafana",{"template_type":"evil;id"})

    def test_service_review_does_not_read_private_environment(self):
        item={"slug":"grafana","state":"existing","action":"keep",
              "driver":"coolify","template_type":"grafana","explanation":"ok"}
        findings=stack._findings(item,{"status":"exited","image":"grafana:latest",
               "secrets":{"password":"secret-value"}})
        self.assertTrue(any(x["id"]=="image" for x in findings))
        self.assertNotIn("secret-value",str(findings))

    def test_coolify_resource_choice_lists_are_redacted(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td)/"does-not-exist.json"
            responses = {
                "context": [{"name": "selfhosted", "fqdn": "https://private",
                             "token": "SENSITIVE_TOKEN"}],
                "project": [{"uuid": "project-123456", "name": "Production",
                             "api_key": "SECRET"}],
                "server": [{"uuid": "server-123456", "name": "Node1",
                            "private_key": "SECRET"}],
            }
            def fake(conf, group, cmd):
                self.assertEqual(cmd, "list")
                return responses[group]
            with patch.object(stack.setup, "_coolify_json", side_effect=fake):
                for field, collection in [
                    ("context","context"),
                    ("project_uuid","project"),
                    ("server_uuid","server"),
                ]:
                    result = stack.field_choices(missing, field, module="grafana")
                    self.assertTrue(result["choices"])
                    self.assertNotIn("SECRET",json.dumps(result))
                    self.assertNotIn("SENSITIVE",json.dumps(result))
            self.assertFalse(missing.exists())

    def test_template_choice_parser_matches_official_plain_text(self):
        response = Result(0, "Available one-click service types:\n\n"
                         "  authentik\n  grafana\n  supabase\n", "")
        with patch.object(stack.setup, "run", return_value=response):
            values = stack.field_choices(Path("/nonexistent/cooler-test.json"),
                                         "template_type",module="grafana")
        self.assertIn({"label":"grafana","value":"grafana"},values["choices"])

    def test_choices_command_registered_and_rejects_sensitive_fields(self):
        parsed=cli.parser().parse_args(["stack","choices","--module","grafana",
                                        "--field","template_type"])
        self.assertEqual(parsed.field,"template_type")
        with self.assertRaises(SystemExit):
            cli.parser().parse_args(["stack","choices","--module","grafana",
                                     "--field","token"])

    def test_stack_command_is_registered_and_not_mutating_from_overview(self):
        opts=cli.parser().parse_args(["stack","overview"])
        self.assertEqual(opts.stack_action,"overview")
        with tempfile.TemporaryDirectory() as td:
            data=json.loads(stack.execute(cli.parser().parse_args(
                ["stack","overview","--config",str(Path(td)/"missing.json")])))
            self.assertIn("summary",data)
            self.assertFalse((Path(td)/"missing.json").exists())


if __name__=="__main__":
    unittest.main()
