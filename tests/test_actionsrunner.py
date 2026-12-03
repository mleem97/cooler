# SPDX-License-Identifier: Apache-2.0
"""Security regression tests for the Docker-managed actionsrunner service."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from cooler import actionsrunner as ar
from cooler.cli import parser

ROOT=Path(__file__).parents[1]
EXAMPLE=ROOT/'examples/runners.json'


class ActionsRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir=Path(self.temp.name)
        self.cfg=self.dir/'runners.json'
        self.secrets=self.dir/'secrets'
        self.secrets.mkdir(mode=0o700)
        raw=json.loads(EXAMPLE.read_text())
        for instance in raw['instances']:
            if instance['provider']=='forgejo':
                f=self.secrets/(instance['id']+'-api-token')
                f.write_text('a'*40)
                f.chmod(0o600)
                instance['token_file']=str(f)
        self.cfg.write_text(json.dumps(raw))
        self.cfg.chmod(0o600)
        self.kube=self.dir/'kubeconfig'
        self.kube.write_text('apiVersion: v1\n')
        self.kube.chmod(0o600)

    def test_preflight_separate_instances_and_no_secrets_in_output(self):
        report=ar.preflight(self.cfg,self.kube)
        self.assertEqual(report['forgejo_pools'],2)
        self.assertEqual(report['github_arc_pools'],1)
        self.assertNotIn('a'*40,str(report))
        self.assertEqual(report['service'],'coolify-actionsrunner')

    def test_symlink_and_insecure_token_rejected(self):
        raw=json.loads(self.cfg.read_text())
        token=Path(raw['instances'][1]['token_file'])
        token.chmod(0o644)
        with self.assertRaises(PermissionError):ar.preflight(self.cfg,self.kube)
        token.chmod(0o600)
        link=self.dir/'link'
        link.symlink_to(self.kube)
        with self.assertRaises(PermissionError):ar.preflight(self.cfg,link)

    def test_credentials_cannot_mount_other_host_path(self):
        raw=json.loads(self.cfg.read_text())
        external=self.dir/'strange'
        external.write_text('a'*40)
        external.chmod(0o600)
        raw['instances'][1]['token_file']=str(external)
        self.cfg.write_text(json.dumps(raw))
        with self.assertRaises(PermissionError):ar.preflight(self.cfg,self.kube)

    def test_install_requires_explicit_approval_before_any_docker(self):
        with patch.object(ar,'_docker_check') as dc:
            with self.assertRaises(PermissionError):
                ar.install(policy=self.cfg,kubeconfig=self.kube,context='dev',approved=False,experimental=True)
            dc.assert_not_called()

    def test_invalid_kube_context_rejected(self):
        with patch('os.geteuid',return_value=0):
            with self.assertRaises(ValueError):
                ar.install(policy=self.cfg,kubeconfig=self.kube,context='dev;rm /',approved=True,experimental=True)

    def test_install_dry_mock_invokes_compose_without_shell(self):
        # Validate the unprivileged test fixture with its real owner first. The
        # following mock exercises deployment orchestration, not credential
        # ownership. Root privileges are simulated only for install().
        preflight_report = ar.preflight(self.cfg, self.kube)
        with patch('os.geteuid',return_value=0), patch.object(ar,'preflight',return_value=preflight_report),\
             patch.object(ar,'_docker_check'), patch('shutil.which',return_value=None),\
             patch.object(ar,'STATE_DIR',self.dir / 'controller-state'), \
             patch.object(ar,'_compose',return_value='installed') as compose:
            result=ar.install(policy=self.cfg,kubeconfig=self.kube,context='safe_context',approved=True,experimental=True)
        self.assertEqual(result,'installed')
        self.assertEqual(compose.call_args.kwargs['context'],'safe_context')

    def test_health_age_and_error(self):
        path=self.dir/'health.json'
        ar._heartbeat(path,{'updated':100.0,'status':'ok'})
        self.assertTrue(ar.health(path,now=101.0))
        self.assertFalse(ar.health(path,now=1000.0))
        ar._heartbeat(path,{'updated':100.0,'status':'degraded'})
        self.assertFalse(ar.health(path,now=101.0))

    def test_loop_reports_degradation_without_spilling_token(self):
        path=self.dir/'health.json'
        with patch.object(ar,'_exec',return_value=SimpleNamespace(returncode=0,stdout='safe_context\n')):
            with self.assertRaises(RuntimeError):
                ar.run_loop(policy=self.cfg,kubeconfig=self.kube,context='safe_context',interval=60,state=path,
                            run_once_fn=lambda *a,**kw: (_ for _ in ()).throw(RuntimeError('secret token')),
                            once=True)
        record=json.loads(path.read_text())
        self.assertEqual(record['status'],'degraded')
        self.assertNotIn('secret',path.read_text())

    def test_loop_success(self):
        path=self.dir/'health.json'
        with patch.object(ar,'_exec',return_value=SimpleNamespace(returncode=0,stdout='ctx\n')):
            result=ar.run_loop(policy=self.cfg,kubeconfig=self.kube,context='ctx',interval=60,state=path,
                                run_once_fn=lambda *a,**kw: ['one updated'],once=True)
        self.assertEqual(result,0)
        self.assertTrue(ar.health(path,now=json.loads(path.read_text())['updated']+1))

    def test_docker_compose_structure(self):
        try:
            import yaml
        except ImportError:
            yaml=None
        if yaml is None:
            raw=ar.COMPOSE.read_text()
            for required in ('name: coolify-actionsrunner', 'container_name: coolify-actionsrunner', 'read_only: true', 'cap_drop: [ALL]', 'healthcheck:'):
                self.assertIn(required,raw)
            self.assertNotIn('/var/run/docker.sock',raw)
            return
        doc=yaml.safe_load(ar.COMPOSE.read_text())
        self.assertEqual(doc['name'],'coolify-actionsrunner')
        srv=doc['services']['coolify-actionsrunner']
        self.assertEqual(srv['container_name'],'coolify-actionsrunner')
        self.assertTrue(srv['read_only'])
        self.assertEqual(srv['cap_drop'],['ALL'])
        self.assertNotIn('ports',srv)
        self.assertNotIn('/var/run/docker.sock',repr(srv))
        self.assertIn('controller-egress',srv['networks'])
        self.assertIn('healthcheck',srv)
        self.assertEqual(len([v for v in srv['volumes'] if v.get('read_only',False)]),3)

    def test_cli_and_service_registered(self):
        opt=parser().parse_args(['actionsrunner','status'])
        self.assertEqual(opt.command,'actionsrunner')
        from cooler.services import BY_NAME
        self.assertIn('coolify-actionsrunner',BY_NAME)


if __name__=='__main__':unittest.main()

class ActionsRunnerAdditionalTests(ActionsRunnerTests):
    # Shares the fixture with the primary suite.

    def test_bad_kube_permissions(self):
        self.kube.chmod(0o644)
        with self.assertRaises(PermissionError):ar.preflight(self.cfg,self.kube)

    def test_secret_dir_world_readable_rejected(self):
        self.secrets.chmod(0o755)
        with self.assertRaises(PermissionError):ar.preflight(self.cfg,self.kube)

    def test_config_not_regular(self):
        with self.assertRaises(PermissionError):ar.preflight(self.dir,self.kube)

    def test_install_interval_limits(self):
        with patch('os.geteuid',return_value=0):
            with self.assertRaises(ValueError):
                ar.install(policy=self.cfg,kubeconfig=self.kube,context='x',interval=1,approved=True,experimental=True)

    def test_install_requires_root(self):
        with patch('os.geteuid',return_value=12345):
            with self.assertRaises(PermissionError):
                ar.install(policy=self.cfg,kubeconfig=self.kube,context='x',approved=True,experimental=True)

    def test_docker_cli_missing(self):
        with patch('shutil.which',return_value=None):
            with self.assertRaises(RuntimeError):ar._docker_check()

    def test_docker_compose_missing(self):
        with patch('shutil.which',return_value='/usr/bin/docker'),patch.object(ar,'_exec',return_value=SimpleNamespace(returncode=1)):
            with self.assertRaises(RuntimeError):ar._docker_check()

    def test_docker_compose_arguments_safe_and_not_shell(self):
        calls=[]
        def fake_exec(argv,**kwargs):
            calls.append((argv,kwargs))
            return SimpleNamespace(returncode=0)
        with patch.object(ar,'_exec',side_effect=fake_exec):
            msg=ar._compose('install',policy=self.cfg,kubeconfig=self.kube,context='ctx',interval=30)
        self.assertIn('install completed',msg)
        cmd,kwargs=calls[0]
        self.assertEqual(cmd[0:2],['docker','compose'])
        self.assertIn('--wait',cmd)
        self.assertIn('COOLER_ACTIONSRUNNER_KUBECONFIG',kwargs['env'])
        self.assertNotIn('a'*40,repr(kwargs))

    def test_compose_failure_is_reported_without_secrets(self):
        with patch.object(ar,'_exec',return_value=SimpleNamespace(returncode=1,stderr='secret token')):
            with self.assertRaises(RuntimeError) as err:
                ar._compose('install',policy=self.cfg,kubeconfig=self.kube,context='ctx')
        self.assertNotIn('secret token',str(err.exception))

    def test_remove_requires_explicit_approval(self):
        with self.assertRaises(PermissionError):ar.remove(approved=False)
        with patch('os.geteuid',return_value=0),patch('shutil.which',return_value='/usr/bin/docker'),patch.object(ar,'_compose',return_value='removed'):
            self.assertEqual(ar.remove(approved=True),'removed')

    def test_bad_health_record_returns_false(self):
        path=self.dir/'health.json'
        path.write_text('{broken json')
        self.assertFalse(ar.health(path))
        path.unlink()
        path.symlink_to(self.kube)
        self.assertFalse(ar.health(path))

    def test_kube_context_mismatch_fails_before_reconcile(self):
        with patch.object(ar,'_exec',return_value=SimpleNamespace(returncode=0,stdout='wrong\n')):
            with self.assertRaises(PermissionError):
                ar.run_loop(policy=self.cfg,kubeconfig=self.kube,context='correct',interval=60,state=self.dir/'state.json',once=True)

    def test_cli_status_with_mock(self):
        opts=parser().parse_args(['actionsrunner','status'])
        from cooler.services import Status
        with patch('cooler.services.status',return_value=Status('coolify-actionsrunner','running','healthy',True)):
            result=ar.execute(opts)
        self.assertIn('running',result)

    def test_cli_start_requires_confirmation(self):
        opts=parser().parse_args(['actionsrunner','start'])
        with self.assertRaises(PermissionError):ar.execute(opts)

    def test_cli_plan_preflight(self):
        opts=parser().parse_args(['actionsrunner','plan','--policy',str(self.cfg),'--kubeconfig',str(self.kube)])
        output=ar.execute(opts)
        self.assertEqual(json.loads(output)['service'],'coolify-actionsrunner')

