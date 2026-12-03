# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from cooler import backup,security,observability,provision,compliance

class KernelBaselineTests(unittest.TestCase):
    def test_plan_is_read_only(self):
        data=security.plan()
        self.assertIn('controls',data)
        self.assertIn('SSH',data['unmanaged_changes'])
        self.assertIn('Docker daemon',data['unmanaged_changes'])
    def test_sysctl_allowlist(self):
        calls=[]
        def runner(argv,**kwargs):
            calls.append(argv)
            return SimpleNamespace(returncode=0)
        security._apply_values({'kernel.dmesg_restrict':'1'},runner=runner)
        self.assertEqual(len(calls),1)
        with self.assertRaises(ValueError):
            security._apply_values({'kernel.modules_disabled':'1'},runner=runner)
        self.assertEqual(len(calls),1)
        with self.assertRaises(ValueError):
            security._apply_values({'kernel.dmesg_restrict':'1; rm -rf /'},runner=runner)
    def test_apply_requires_authorization(self):
        with self.assertRaises(PermissionError):security.apply(approved=False)
        with self.assertRaises(PermissionError):security.rollback(approved=False)
    def test_apply_and_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            vals={k:'0' for k in security.KERNEL}
            commands=[]
            def run(argv,**kwargs):
                commands.append(argv)
                return SimpleNamespace(returncode=0)
            with patch('cooler.security.os.geteuid',return_value=0),patch('cooler.security._get',side_effect=lambda key: vals[key]):
                msg=security.apply(approved=True,root=root,runner=run)
                self.assertIn('Applied',msg)
                self.assertTrue((root/'etc/sysctl.d/98-cooler-security.conf').is_file())
                self.assertTrue((root/'var/lib/cooler/security-state.json').is_file())
                self.assertTrue(all('sysctl'==a[0] for a in commands))
                # CI fixtures are owned by the CI user, not root. File-owner
                # enforcement is tested separately; this covers rollback logic.
                with patch.object(security,'_file_safe') as file_check:
                    self.assertIn('restored',security.rollback(approved=True,root=root,runner=run))
                    self.assertEqual(file_check.call_count,2)
                self.assertFalse((root/'etc/sysctl.d/98-cooler-security.conf').exists())
                self.assertFalse((root/'var/lib/cooler/security-state.json').exists())
    def test_failed_apply_rolls_back(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);calls=[]
            def run(argv,**kw):
                calls.append(argv)
                return SimpleNamespace(returncode=1 if len(calls)==2 else 0)
            with patch('cooler.security.os.geteuid',return_value=0),patch('cooler.security._get',return_value='0'):
                with self.assertRaises(RuntimeError):security.apply(approved=True,root=root,runner=run)
                self.assertFalse((root/'etc/sysctl.d/98-cooler-security.conf').exists())
                self.assertFalse((root/'var/lib/cooler/security-state.json').exists())
    def test_refuse_unsafe_file(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'file'
            f.symlink_to('/etc/passwd')
            with self.assertRaises(PermissionError):security._file_safe(f)

class ResticTests(unittest.TestCase):
    def test_sample(self):
        # Sample must never contain a real credential.
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);pw=root/'password';pw.write_text('a'*40);pw.chmod(0o600)
            config=json.loads((Path(__file__).parents[1]/'examples/backup.json').read_text())
            config['password_file']=str(pw)
            path=root/'backup.json';path.write_text(json.dumps(config));path.chmod(0o600)
            self.assertEqual(backup.load(path)['schema'],1)
            config['paths']=['/'];path.write_text(json.dumps(config))
            with self.assertRaises(ValueError):backup.load(path)
            config['paths']=['/data'];config['repository']='http://evil'
            path.write_text(json.dumps(config))
            with self.assertRaises(ValueError):backup.load(path)
    def test_config_symlink_and_permissions(self):
        with tempfile.TemporaryDirectory() as td:
            f=Path(td)/'backup';f.write_text('{}');f.chmod(0o644)
            with self.assertRaises(PermissionError):backup.load(f)
            f.chmod(0o600)
            with self.assertRaises(ValueError):backup.load(f)
            f.unlink();f.symlink_to('/etc/passwd')
            with self.assertRaises(PermissionError):backup.load(f)
    def test_call_never_logs_secrets(self):
        seen=[]
        def run(argv,**kw):
            seen.append((argv,kw['env']))
            return SimpleNamespace(returncode=0,stdout='OK')
        conf={'repository':'/backups','password_file':'/etc/cooler/secrets/pass'}
        self.assertEqual(backup._call(['check'],conf,runner=run),'OK')
        self.assertEqual(seen[0][0],['restic','check'])
        self.assertNotIn('pass',str(seen[0][0]))
    def test_reject_restore_target(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td);(path/'dummy').write_text('data')
            args=SimpleNamespace(config=Path('unused'),backup_cmd='restore',yes=True,target=str(path),snapshot='latest')
            with patch('cooler.backup.load',return_value={'schema':1}):
                with self.assertRaises(ValueError):backup.execute(args)
    def test_never_run_without_yes(self):
        with patch('cooler.backup.load',return_value={'schema':1}):
            with self.assertRaises(PermissionError):backup.execute(SimpleNamespace(config=Path('none'),backup_cmd='run',yes=False))

class ObservabilityTests(unittest.TestCase):
    def setUp(self):self.obj=json.loads((Path(__file__).parents[1]/'examples/observability.json').read_text())
    def test_load_template(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'config';p.write_text(json.dumps(self.obj));p.chmod(0o600)
            self.assertEqual(len(observability.load(p)['images']),5)
            self.obj['images']['grafana']='grafana/grafana:latest';p.write_text(json.dumps(self.obj))
            with self.assertRaises(ValueError):observability.load(p)
    def test_stack_is_private(self):
        stack=observability.stack(self.obj)
        self.assertTrue(stack['networks']['observability']['internal'])
        for name,service in stack['services'].items():
            self.assertTrue(service['read_only'])
            self.assertNotIn('privileged',service)
            self.assertEqual(service['cap_drop'],['ALL'])
            for port in service.get('ports',[]):self.assertTrue(port.startswith('127.0.0.1:'))
    def test_scaffold_creates_no_deployment(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'new-stack'
            with self.assertRaises(PermissionError):observability.scaffold(self.obj,out,approved=False)
            msg=observability.scaffold(self.obj,out,approved=True)
            self.assertIn('Created',msg)
            self.assertTrue((out/'compose.json').exists())
            p=out/'secrets/grafana-admin-password'
            self.assertEqual(p.stat().st_mode & 0o777,0o600)
            with self.assertRaises(RuntimeError):observability.scaffold(self.obj,out,approved=True)
    def test_readonly_report(self):
        with patch('cooler.observability.load',return_value=self.obj):
            res=observability.execute(SimpleNamespace(config=Path('none'),obs_cmd='plan'))
            self.assertIn('127.0.0.1',res)

class VMTests(unittest.TestCase):
    def test_incus_vm_plan(self):
        plan=provision.plan_vm('incus','cooler-vm42',2,4096,30,'images:debian/13')
        self.assertIn('--vm',plan.command_sequence[0])
        self.assertIn('limits.cpu=2',plan.command_sequence[0])
    def test_proxmox_clone(self):
        plan=provision.plan_vm('proxmox','200',4,8192,50,'100')
        self.assertEqual(plan.command_sequence[0][:2],('qm','clone'))
    def test_invalid_quota_and_template(self):
        for args in [('incus','bad name',1,1024,10,'images:debian/13'),
                     ('incus','good-name',0,1024,10,'images:debian/13'),
                     ('incus','good-name',2,1024,10,'https://evil host'),
                     ('proxmox','100',2,1024,10,'100')]:
            with self.subTest(args=args),self.assertRaises(ValueError):provision.plan_vm(*args)
    def test_refuses_without_yes(self):
        obj=provision.plan_vm('proxmox','200',4,8192,50,'100')
        with self.assertRaises(PermissionError):provision.execute_vm(obj,approved=False)
    def test_apply_preflight_no_existing(self):
        obj=provision.plan_vm('incus','myvm',2,2048,20,'images:debian/13')
        calls=[]
        def run(argv,**kw):
            calls.append(argv)
            return SimpleNamespace(returncode=1 if argv[1]=='info' else 0)
        with patch('os.geteuid',return_value=0),patch('shutil.which',return_value='/usr/bin/incus'):
            self.assertIn('Created',provision.execute_vm(obj,approved=True,run=run))
        self.assertEqual(len(calls),2)
    def test_apply_refuses_existing(self):
        obj=provision.plan_vm('proxmox','200',2,2048,20,'100')
        with patch('os.geteuid',return_value=0),patch('shutil.which',return_value='/usr/sbin/qm'):
            with self.assertRaises(RuntimeError):provision.execute_vm(obj,approved=True,run=lambda *a,**kw:SimpleNamespace(returncode=0))

class ComplianceTests(unittest.TestCase):
    def test_not_certified(self):
        from cooler.audit import Finding
        with patch('cooler.compliance.host_audit',return_value=[Finding('ssh.passwordauthentication','pass','no','CIS')]), patch('cooler.compliance.inspect_kernel',return_value=[]):
            report=compliance.report()
        self.assertFalse(report['certified'])
        self.assertIn('not-assessed',[x['status'] for x in report['controls']])
        self.assertNotIn('certified": true',json.dumps(report).lower())
