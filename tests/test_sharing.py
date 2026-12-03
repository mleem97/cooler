# SPDX-License-Identifier: Apache-2.0
"""Security regression tests for multi-tenant physical-capacity sharing."""
from pathlib import Path
import json
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cooler.sharing import Store, assign_via_official_cli, verify_context, address
from cooler.cli import parser
from cooler.sharing_cli import execute


class SharingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / 'sharing.db'
        self.db = Store(self.db_path, testing=True)

    def seed(self):
        self.db.pool_add('host1', 'Host #1', 'proxmox', 'operator')
        self.db.endpoint_add('tenant-vm-a', 'host1', 'proxmox-vm', '10.100.1.3', 'root', 22, 'operator', 'operator')
        self.db.endpoint_add('tenant-vm-b', 'host1', 'proxmox-vm', '10.100.1.4', 'deploy', 2222, 'operator', 'operator')

    def test_read_only_never_creates_inventory(self):
        with self.assertRaises(FileNotFoundError): self.db.snapshot()
        self.assertFalse(self.db_path.exists())

    def test_record_request_approve_release(self):
        self.seed()
        first = self.db.request(11, 'host1', 'alice', 'web service', 'operator')
        second = self.db.request(12, 'host1', 'bob', 'app service', 'operator')
        self.assertEqual(self.db.snapshot()['requests'][0]['status'], 'pending')
        self.db.approve(first, 'tenant-vm-a', 'admin', 'operator')
        with self.assertRaises(ValueError):
            self.db.approve(second, 'tenant-vm-a', 'admin', 'operator')
        self.db.approve(second, 'tenant-vm-b', 'admin', 'operator')
        self.assertEqual(self.db.snapshot()['endpoints'][0]['state'], 'reserved')
        self.db.deny(second, 'scope withdrawn', 'operator')
        self.assertEqual(self.db.snapshot()['endpoints'][1]['state'], 'available')
        self.assertGreaterEqual(len(self.db.snapshot()['events']), 8)

    def test_wrong_pool_or_direct_docker_host_refused(self):
        self.db.pool_add('host1', 'Host #1', 'proxmox', 'operator')
        self.db.pool_add('host2', 'Host #2', 'proxmox', 'operator')
        with self.assertRaises(ValueError):
            self.db.endpoint_add('unsafe', 'host1', 'shared-docker', '10.100.1.8','root',22,'op','op')
        with self.assertRaises(ValueError):
            self.db.endpoint_add('unsafe', 'host1', 'incus-lxc', '10.100.1.8','root',22,'op','op')
        self.db.endpoint_add('different-pool', 'host2', 'vm','10.100.1.8','root',22,'op','op')
        req = self.db.request(11,'host1','alice','why','operator')
        with self.assertRaises(ValueError):
            self.db.approve(req,'different-pool','reviewer','operator')

    def test_duplicate_address_rejected_and_controls(self):
        self.seed()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.endpoint_add('tenant-vm-c','host1','vm','10.100.1.3','root',22,'operator','operator')
        for host in ('127.0.0.1','169.254.1.3','0.0.0.0','bad..host','-host.local'):
            with self.assertRaises(ValueError): address(host)
        with self.assertRaises(ValueError): self.db.request(-1,'host1','alice','why','op')
        with self.assertRaises(ValueError): self.db.request(1,'host1','alice\nuser','why','op')

    def test_failed_approval_rolls_back(self):
        self.seed()
        request = self.db.request(11,'host1','alice','why','op')
        with self.assertRaises(ValueError): self.db.approve(request,'missing','reviewer','op')
        item = self.db.get_for_assignment if False else self.db.snapshot()['requests'][0]
        self.assertEqual(item['status'],'pending')

    def test_context_must_belong_to_requesting_team(self):
        def fake(argv,**kw): return subprocess.CompletedProcess(argv,0,json.dumps({'id':222}),'')
        with self.assertRaisesRegex(ValueError,'DIFFERENT team'):
            verify_context('team-a',333,runner=fake)
        verify_context('team-a',222,runner=fake)
        with self.assertRaises(ValueError): verify_context('../bad',222,runner=fake)

    def test_assignment_uses_official_cli_and_no_shell(self):
        self.seed()
        req = self.db.request(31,'host1','alice','why','op')
        self.db.approve(req,'tenant-vm-a','reviewer','op')
        recorded = []
        def fake(argv,**kw):
            recorded.append(argv)
            if argv[-2:] == ['teams','current']:
                return subprocess.CompletedProcess(argv,0,'{"id":31}','')
            return subprocess.CompletedProcess(argv,0,'{"uuid":"abc123def456"}','')
        rid = assign_via_official_cli(self.db,req,context='team31',key_uuid='abcdef123456',operator='op',runner=fake)
        self.assertEqual(rid,'abc123def456')
        self.assertEqual(self.db.snapshot()['requests'][0]['status'],'assigned')
        self.assertEqual(recorded[1],['coolify','--context','team31','--format','json','server','add','cooler-tenant-vm-a','10.100.1.3','abcdef123456','--port','22','--user','root','--validate'])
        self.assertEqual(self.db.snapshot()['endpoints'][0]['state'],'assigned')

    def test_unverified_failure_requires_reconciliation_no_repeat(self):
        self.seed()
        req = self.db.request(31,'host1','alice','why','op')
        self.db.approve(req,'tenant-vm-a','reviewer','op')
        def fake(argv,**kw):
            if argv[-2:] == ['teams','current']:
                return subprocess.CompletedProcess(argv,0,'{"id":31}','')
            return subprocess.CompletedProcess(argv,1,'','connection lost')
        with self.assertRaises(RuntimeError):
            assign_via_official_cli(self.db,req,context='team31',key_uuid='abcdef123456',operator='op',runner=fake)
        self.assertEqual(self.db.snapshot()['requests'][0]['status'],'needs-review')
        with self.assertRaises(ValueError):
            assign_via_official_cli(self.db,req,context='team31',key_uuid='abcdef123456',operator='op',runner=fake)

    def test_revocation_requires_explicit_offboarding(self):
        self.seed()
        req = self.db.request(31,'host1','alice','why','op')
        self.db.approve(req,'tenant-vm-a','reviewer','op')
        self.db.assigned(req,'team31','serverABC','op')
        with self.assertRaises(ValueError): self.db.finalize_revoke(req,'op')
        self.db.revoke(req,'op')
        self.assertEqual(self.db.snapshot()['endpoints'][0]['state'],'assigned')
        self.db.finalize_revoke(req,'op')
        self.assertEqual(self.db.snapshot()['endpoints'][0]['state'],'available')
        self.assertEqual(self.db.snapshot()['requests'][0]['status'],'revoked')

    def test_cli_parser_and_operator_request(self):
        self.seed()
        options = parser().parse_args(['sharing','request','--team-id','41','--pool','host1','--requested-by','alice','--purpose','demo','--yes'])
        msg = execute(options, lambda *_: True,store=self.db)
        self.assertIn('Request submitted',msg)
        opt2 = parser().parse_args(['sharing','list','--json'])
        output = execute(opt2,lambda *_:True,store=self.db)
        self.assertEqual(json.loads(output)['requests'][0]['team_id'],41)
        self.assertEqual(self.db.snapshot()['requests'][0]['requester'],'alice')

    def test_root_boundary_checks(self):
        store = Store(self.db_path)
        with patch('cooler.sharing.os.geteuid',return_value=1000):
            with self.assertRaises(PermissionError): store.connect(write=True)
        self.assertFalse(self.db_path.exists())

if __name__ == '__main__': unittest.main()

# Additional tests are appended as a separate group for security-focused CI.
class SharingNegativePathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / 'ledger.db', testing=True)
        self.store.pool_add('pool-a','Pool','proxmox','operator')
        self.store.endpoint_add('tenant-vm','pool-a','vm','10.2.3.4','root',22,'operator','operator')
        self.request = self.store.request(5,'pool-a','alice','backend','operator')

    def test_denial_and_illegal_transition(self):
        self.store.deny(self.request,'No resources','operator')
        with self.assertRaises(ValueError):
            self.store.approve(self.request,'tenant-vm','reviewer','operator')
        with self.assertRaises(ValueError): self.store.revoke(self.request,'operator')
        with self.assertRaises(ValueError): self.store.assigned(self.request,'test','test-uuid','operator')

    def test_approval_double_use_rejected(self):
        self.store.approve(self.request,'tenant-vm','reviewer','operator')
        with self.assertRaises(ValueError): self.store.approve(self.request,'tenant-vm','reviewer','operator')
        with self.assertRaises(ValueError): self.store.deny(self.request,'Bad\nreason','operator')

    def test_mutation_failure_state_and_manual_reconcile(self):
        self.store.approve(self.request,'tenant-vm','reviewer','operator')
        with self.assertRaises(ValueError): self.store.transition(self.request,'pending','assigned','operator')
        self.store.transition(self.request,'approved','needs-review','operator')
        self.store.assigned(self.request,'team5','server-abc','operator')
        self.assertEqual(self.store.snapshot()['requests'][0]['status'],'assigned')

    def test_context_invalid_json_status_and_timeout(self):
        with self.assertRaises(RuntimeError):
            verify_context('team5',5,runner=lambda a,**kw: subprocess.CompletedProcess(a,1,'','fail'))
        with self.assertRaises(RuntimeError):
            verify_context('team5',5,runner=lambda a,**kw: subprocess.CompletedProcess(a,0,'Not JSON',''))
        def timeout(argv,**kw): raise subprocess.TimeoutExpired(argv,45)
        with self.assertRaises(RuntimeError): verify_context('team5',5,runner=timeout)

    def test_endpoint_bad_user_port_and_platform(self):
        with self.assertRaises(ValueError):
            self.store.pool_add('pool-b','Name','unknown','op')
        with self.assertRaises(ValueError):
            self.store.endpoint_add('tenant-new','pool-a','vm','10.2.3.5','root;touch',22,'op','op')
        with self.assertRaises(ValueError):
            self.store.endpoint_add('tenant-new','pool-a','vm','10.2.3.5','root',70000,'op','op')
        with self.assertRaises(ValueError): self.store.get_for_assignment('not-exist')

    def test_operator_rejects_unattested_vm(self):
        opts=parser().parse_args(['sharing','endpoint','vm2','--pool','pool-a','--kind','vm',
                                 '--address','10.2.3.6','--attested-by','operator','--yes'])
        with self.assertRaises(ValueError): execute(opts,lambda *_:True,store=self.store)
        self.assertEqual(len(self.store.snapshot()['endpoints']),1)

    def test_operator_cli_no_confirmation_aborts(self):
        opts=parser().parse_args(['sharing','approve',self.request,'--endpoint','tenant-vm',
                                 '--reviewer','operator'])
        self.assertEqual(execute(opts,lambda *_:False,store=self.store),'Aborted')
        self.assertEqual(self.store.snapshot()['requests'][0]['status'],'pending')
