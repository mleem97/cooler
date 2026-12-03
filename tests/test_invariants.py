"""Non-destructive checks that protect public deployment defaults."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cooler import cli, manager, services
from cooler.runtime import Result

ROOT=Path(__file__).resolve().parents[1]

class SafetyInvariants(unittest.TestCase):
    def test_apply_beta_preflight_cannot_mutate(self):
        missing=manager.PlannedAction('coolify-proxy','missing','install-beta','test')
        stopped=manager.PlannedAction('coolify-proxy-socket','exited','start','test')
        with patch.object(cli, 'require_root'), patch.object(cli,'plan',return_value=[stopped,missing]), \
             patch.object(cli,'operate') as mutate, patch.object(cli,'install_service') as provision:
            with self.assertRaises(RuntimeError):
                cli.do_apply('edge',experimental=False,manager=None)
            mutate.assert_not_called(); provision.assert_not_called()

    def test_apply_wazuh_requires_existing_manager_before_any_changes(self):
        missing=manager.PlannedAction('coolify-wazuh','missing','install-beta','test')
        stopped=manager.PlannedAction('coolify-proxy','exited','start','test')
        with patch.object(cli,'require_root'), patch.object(cli,'plan',return_value=[stopped,missing]), \
             patch.object(cli,'operate') as mutate:
            with self.assertRaisesRegex(RuntimeError,'manager|Manager'):
                cli.do_apply('all',experimental=True,manager=None)
            mutate.assert_not_called()

    def test_edge_recovery_fails_closed_when_dependency_missing(self):
        with patch.object(services,'require_root'),patch.object(services,'status',return_value=services.Status('coolify-proxy-socket','missing')) as stat, patch.object(services,'operate') as op:
            reports=services.repair_edge()
            self.assertEqual(stat.call_count,1)
            op.assert_not_called()
            self.assertIn('Abbruch',reports[0])

    def test_edge_recovery_does_not_restart_healthy(self):
        def healthy(name): return services.Status(name,'running','healthy',True)
        with patch.object(services,'require_root'),patch.object(services,'status',side_effect=healthy),patch.object(services,'operate') as op:
            reports=services.repair_edge()
            op.assert_not_called()
            self.assertEqual(len(reports),3)

    def test_edge_recovery_stopped_starts_in_dependency_order(self):
        def state(name): return services.Status(name,'exited','none',True)
        with patch.object(services,'require_root'),patch.object(services,'status',side_effect=state),patch.object(services,'operate',return_value='OK') as op,patch.object(services,'wait_ready',return_value=False) as health:
            reports=services.repair_edge()
            self.assertEqual(len(reports),2) # start then fail readiness; do not start dependent containers
            self.assertEqual(op.call_args.args,('coolify-proxy-socket','start'))
            health.assert_called_once_with('coolify-proxy-socket')

    def test_logs_argv_cannot_be_substituted(self):
        with patch.object(services,'run',return_value=Result(0,'safe logs','')) as tool:
            self.assertIn('safe',services.logs('coolify-proxy',10))
            argv=tool.call_args.args[0]
            self.assertEqual(argv,['docker','logs','--timestamps','--tail','10','coolify-proxy'])

    def test_wazuh_systemd_service_has_no_docker_name_execution(self):
        from cooler.services import BY_NAME
        self.assertEqual(BY_NAME['coolify-wazuh'].kind,'systemd')
        self.assertEqual(BY_NAME['coolify-wazuh'].target,'wazuh-agent')

    def test_update_does_not_modify_docker_by_default(self):
        source=(ROOT/'cooler'/'updater.py').read_text()
        self.assertNotIn('docker compose pull',source)
        self.assertNotIn('docker restart',source)

    @unittest.skipIf(os.geteuid()==0,'CI user-install test runs as non-root (root integration tested separately)')
    def test_user_install_and_completion_in_sandbox(self):
        with tempfile.TemporaryDirectory() as home:
            env=os.environ.copy(); env['HOME']=home
            p=subprocess.run(['bash',str(ROOT/'install.sh'),'--user'],env=env,text=True,capture_output=True,timeout=40)
            self.assertEqual(p.returncode,0,p.stderr)
            exe=Path(home)/'.local/bin/cooler'
            run=subprocess.run([str(exe),'version'],env=env,text=True,capture_output=True)
            self.assertEqual(run.returncode,0,run.stderr)
            self.assertIn((ROOT / 'VERSION').read_text().strip(),run.stdout)
            self.assertTrue((Path(home)/'.config/fish/completions/cooler.fish').exists())

class InstallerBoundaryTests(unittest.TestCase):
    @unittest.skipIf(os.geteuid()==0,'CI user-install test runs as non-root (root integration tested separately)')
    def test_foreign_binary_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as home:
            env=os.environ.copy(); env['HOME']=home
            bin_dir=Path(home)/'.local/bin'
            bin_dir.mkdir(parents=True)
            foreign=bin_dir/'cooler'
            foreign.write_text('#!/bin/sh\necho FOREIGN\n')
            foreign.chmod(0o755)
            result=subprocess.run(['bash',str(ROOT/'install.sh'),'--user'],env=env,text=True,capture_output=True,timeout=40)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('FOREIGN',foreign.read_text())
            self.assertFalse((Path(home)/'.local/share/cooler/current').exists())
