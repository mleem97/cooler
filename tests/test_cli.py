from pathlib import Path
import unittest
from unittest.mock import patch

from cooler import cli
from cooler import completions
from cooler import services
from cooler import manager
from cooler import audit


class CLITests(unittest.TestCase):
    def test_cli_version(self):
        self.assertEqual(cli.main(['version']),0)
        with self.assertRaises(SystemExit) as exit_ctx:
            cli.main(['--version'])
        self.assertEqual(exit_ctx.exception.code, 0)

    def test_installed_release_does_not_silently_use_legacy_tui(self):
        from unittest.mock import patch
        fake_path = Path("/opt/cooler/releases/v0.7.0/cooler/cli.py")
        with patch.object(cli, "__file__", str(fake_path)), \
             patch.object(Path, "exists", return_value=False), \
             patch("cooler.ui.run_tui") as legacy:
            with self.assertRaisesRegex(RuntimeError, "Native Go TUI is missing"):
                cli._launch_tui()
            legacy.assert_not_called()

    def test_commands_parse(self):
        for argv in (['plan','--profile','edge'],['apply','--profile','observability','--yes','--experimental'],['service','install','coolify-bugsink','--yes'],['update','--check'],['coolify','context','verify'],['completion','bash'],['rollback','--yes']):
            self.assertIsNotNone(cli.parser().parse_args(argv))

    def test_no_mutating_apply_without_confirmation(self):
        with patch('sys.stdin.isatty',return_value=False),patch.object(cli,'do_apply') as apply:
            result=cli.main(['apply','--profile','edge'])
            self.assertEqual(result,1)  # Denied because no approval
            apply.assert_not_called()

    def test_coolify_delegation(self):
        with patch.object(cli,'command_exists',return_value=True),patch('subprocess.call',return_value=0) as call:
            self.assertEqual(cli.official_coolify(['context','verify']),0)
            call.assert_called_once_with(['coolify','context','verify'])

    def test_no_coolify_binary(self):
        with patch.object(cli,'command_exists',return_value=False):
            with self.assertRaisesRegex(RuntimeError,'official|Official'):
                cli.official_coolify(['resource','list'])

    def test_service_names_are_strict(self):
        with self.assertRaises(ValueError):
            services.status('--privileged')
        with self.assertRaises(ValueError):
            services.logs('../etc/passwd')
        with self.assertRaises(ValueError):
            services.logs('coolify',999999)

    def test_service_install_beta_gate(self):
        with patch.object(services, 'require_root'):
            with self.assertRaisesRegex(RuntimeError,'Beta|beta'):
                services.install_service('coolify-bugsink',experimental=False)

    def test_coolify_passthrough_without_token_reparse(self):
        argv=cli.parser().parse_args(['coolify','--','context','verify','--context','staging'])
        self.assertEqual(argv.coolify_args,['--','context','verify','--context','staging'])

    def test_completions_are_supported(self):
        for shell in ('bash','zsh','fish'):
            self.assertIn('cooler',completions.generate(shell))
        with self.assertRaises(ValueError): completions.generate('powershell')

    def test_plan_from_missing_states(self):
        fake=lambda n: services.Status(n,'missing')
        with patch.object(manager,'status',side_effect=fake):
            actions=manager.plan('edge')
        self.assertEqual(len(actions),3)
        self.assertTrue(all(x.action=='install-beta' for x in actions))

    def test_read_only_audit_format(self):
        f=[audit.Finding('ssh.passwordauthentication','warn','passwordauth yes','CIS')]
        self.assertIn('WARN',audit.format_findings(f))
        self.assertIn('"framework"',audit.format_findings(f,json_output=True))

    def test_effective_sshd_parse(self):
        self.assertEqual(audit._sshd_value('passwordauthentication','permitrootlogin no\npasswordauthentication yes\n'),'yes')
        self.assertIsNone(audit._sshd_value('unrelated','passwordauthentication yes'))

    def test_service_ready(self):
        self.assertTrue(services.Status('x','running','healthy',True).ready)
        self.assertFalse(services.Status('x','running','unhealthy',True).ready)
        self.assertFalse(services.Status('x','exited','none',True).ready)
