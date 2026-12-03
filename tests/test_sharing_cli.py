# SPDX-License-Identifier: Apache-2.0
"""CLI transition tests: operator approvals, explicit confirmation, remote guards."""
from pathlib import Path
import json
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from cooler.cli import parser
from cooler.sharing import Store
from cooler.sharing_cli import execute, _server_check


class SharingCLITests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.store=Store(Path(td.name)/'sharing.db',testing=True)

    def cli(self, *args, approved=True):
        cmd=parser().parse_args(['sharing',*args])
        return execute(cmd,lambda *_:approved,store=self.store)

    def test_pool_endpoint_request_approve_deny(self):
        self.assertIn('Pool', self.cli('pool','pve-a','--name','PVE host','--platform','proxmox','--yes'))
        self.assertIn('Dedicated VM', self.cli('endpoint','vm-a','--pool','pve-a','--kind','proxmox-vm',
                                              '--address','10.2.3.4','--attested-by','operator',
                                              '--isolation-attested','--yes'))
        request_msg=self.cli('request','--team-id','42','--pool','pve-a',
                             '--requested-by','alice','--purpose','apps','--yes')
        req=request_msg.rsplit(' ',1)[-1]
        self.assertIn('approved',self.cli('approve',req,'--endpoint','vm-a','--reviewer','operator','--yes'))
        self.assertIn('denied',self.cli('deny',req,'--reason','revoked before rollout','--yes'))
        self.assertEqual(self.store.snapshot()['endpoints'][0]['state'],'available')

    def test_official_cli_assign_and_revocation(self):
        self.cli('pool','pve-a','--name','PVE host','--platform','proxmox','--yes')
        self.cli('endpoint','vm-a','--pool','pve-a','--kind','proxmox-vm','--address','10.2.3.4',
                 '--attested-by','operator','--isolation-attested','--yes')
        req=self.cli('request','--team-id','42','--pool','pve-a','--requested-by','alice',
                     '--purpose','apps','--yes').rsplit(' ',1)[-1]
        self.cli('approve',req,'--endpoint','vm-a','--reviewer','operator','--yes')
        with patch('cooler.sharing_cli.assign_via_official_cli',return_value='server123') as remote:
            self.assertIn('server123',self.cli('assign',req,'--context','team42','--key-uuid','abcdef12345','--yes'))
            remote.assert_called_once()
        self.store.assigned(req,'team42','server123','operator')
        self.assertIn('Revocation pending', self.cli('revoke',req,'--yes'))
        with self.assertRaises(ValueError):
            self.cli('finalize-revoke',req,'--yes')
        self.assertIn('endpoint released',self.cli('finalize-revoke',req,'--confirmed-remote-disabled','--yes'))

    def test_reconcile_requires_correct_remote_team_and_vm(self):
        self.cli('pool','pve-a','--name','PVE host','--platform','proxmox','--yes')
        self.cli('endpoint','vm-a','--pool','pve-a','--kind','vm','--address','10.2.3.4',
                 '--attested-by','operator','--isolation-attested','--yes')
        req=self.cli('request','--team-id','42','--pool','pve-a','--requested-by','alice',
                     '--purpose','apps','--yes').rsplit(' ',1)[-1]
        self.cli('approve',req,'--endpoint','vm-a','--reviewer','operator','--yes')
        self.store.transition(req,'approved','needs-review','operator')
        with patch('cooler.sharing_cli._server_check') as verifier:
            self.assertIn('verified existing',self.cli('reconcile',req,'--context','team42','--server-uuid','abc123','--yes'))
            verifier.assert_called_once_with('team42',42,'abc123','10.2.3.4')
        self.assertEqual(self.store.snapshot()['requests'][0]['status'],'assigned')

    def test_server_check_rejects_cross_vm_even_with_valid_team(self):
        def cli_call(argv,**kwargs):
            if argv[-2:] == ['teams','current']:
                return subprocess.CompletedProcess(argv,0,'{"id":42}','')
            return subprocess.CompletedProcess(argv,0,'{"uuid":"server-abc","ip":"10.2.3.99"}','')
        with patch('subprocess.run',side_effect=cli_call):
            with self.assertRaisesRegex(ValueError,'does not match'):
                _server_check('team42',42,'server-abc','10.2.3.4')
        with patch('subprocess.run',side_effect=cli_call):
            with self.assertRaises(ValueError):
                _server_check('../invalid',42,'server-abc','10.2.3.4')

    def test_requires_confirmation(self):
        opts=parser().parse_args(['sharing','pool','pve-a','--name','PVE','--platform','proxmox'])
        self.assertEqual(execute(opts,lambda *_:False,store=self.store),'Aborted')
        self.assertFalse(self.store.path.exists())

if __name__ == '__main__': unittest.main()
