# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from cooler.runners import load_policy, namespace_templates, install_controller
from cooler.autoscale import run_once, timer_files, _context

EXAMPLE=Path(__file__).parents[1]/'examples/runners.json'

class RunnerControllerTests(unittest.TestCase):
    def setUp(self):self.pools=load_policy(EXAMPLE)[0]
    def test_namespace_restrictions_and_quota(self):
        manifests=namespace_templates(self.pools,'forgejo-main')
        self.assertEqual(len(manifests),3)
        self.assertEqual(manifests[0]['metadata']['labels']['pod-security.kubernetes.io/enforce'],'restricted')
        self.assertEqual(manifests[1]['spec']['hard']['pods'],'7')
        self.assertEqual(manifests[2]['spec']['policyTypes'],['Ingress'])
        with self.assertRaises(ValueError):namespace_templates(self.pools,'unknown')
    def test_runner_image_digest_required(self):
        self.assertTrue(all('@sha256:' in p.image for p in self.pools))
    def test_controller_apply_guard(self):
        with self.assertRaises(PermissionError):install_controller(version='0.13.0',approved=False)
        with self.assertRaises(ValueError):install_controller(version='latest',approved=True)
        calls=[]
        with patch('shutil.which',return_value='/usr/bin/helm'):
            r=install_controller(version='0.13.0',approved=True,execute=lambda a,**kw:(calls.append(a) or SimpleNamespace(returncode=0)))
        self.assertIn('0.13.0',calls[0])
    def test_no_autoscale_without_yes(self):
        with self.assertRaises(PermissionError):run_once(self.pools,approved=False)
    def test_missing_auth_prevents_all_mutations(self):
        with tempfile.TemporaryDirectory() as td:
            calls=[]
            with patch('cooler.autoscale.token_file_read',side_effect=FileNotFoundError):
                with self.assertRaises(FileNotFoundError):
                    run_once(self.pools,approved=True,lock_path=Path(td)/'lock',reconcile_fn=lambda *a,**kw:calls.append(1))
            self.assertEqual(calls,[])
    def test_lock_and_each_forgejo_instance(self):
        calls=[]
        with tempfile.TemporaryDirectory() as td,patch('cooler.autoscale.token_file_read',return_value='scoped-secret'):
            output=run_once(self.pools,approved=True,lock_path=Path(td)/'lock',
                reconcile_fn=lambda pool,token,approved:(calls.append((pool.instance,token,approved)) or ['created job']))
        self.assertEqual(len(calls),2)
        self.assertEqual(len(output),2)
        self.assertFalse(any('github' in x[0] for x in calls))
    def test_timer_does_not_execute_web_install(self):
        service,timer=timer_files('my-cluster')
        self.assertIn('KUBECONFIG=/etc/cooler/kubeconfig',service)
        self.assertIn('ProtectSystem=strict',service)
        self.assertIn('--kube-context=my-cluster',service)
        self.assertIn('OnUnitInactiveSec=1min',timer)
        for bad in ('cluster;rm','cluster name','\nExecStart=/bin/sh'):
            with self.assertRaises(ValueError):_context(bad)
