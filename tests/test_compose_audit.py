import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from cooler.compose_audit import analyze_compose, audit_compose
from cooler.runtime import Result

class ComposeAuditTests(unittest.TestCase):
    def test_detects_privilege_and_socket_and_public_database(self):
        data={'services':{'db':{'privileged':True,'image':'postgres:latest','cap_add':['SYS_ADMIN'],
              'volumes':['/var/run/docker.sock:/var/run/docker.sock:ro'],
              'ports':['5432:5432'],'read_only':False}}}
        findings=analyze_compose(data)
        ids={x.id for x in findings}
        self.assertIn('compose.db.privileged',ids)
        self.assertIn('compose.db.docker-socket',ids)
        self.assertIn('compose.db.published-port',ids)
        self.assertIn('compose.db.healthcheck',ids)
        self.assertTrue(any(x.result=='fail' for x in findings))

    def test_hardened_service_without_warnings(self):
        data={'services':{'app':{'image':'nginx:1.28','read_only':True,
              'security_opt':['no-new-privileges:true'],'healthcheck':{'test':['CMD','true']},
              'ports':['127.0.0.1:8080:80']}}}
        findings=analyze_compose(data)
        self.assertFalse(any(x.result in ('warn','fail') for x in findings),findings)

    def test_does_not_log_env_secret_values(self):
        data={'services':{'app':{'image':'app:1.0','environment':{'TOKEN':'VERY_SECRET_VALUE'}}}}
        findings=analyze_compose(data)
        self.assertNotIn('VERY_SECRET_VALUE',repr(findings))

    def test_uses_read_only_no_interpolate_render(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'compose.yml';p.write_text('services: {}\n')
            with patch('cooler.compose_audit.run',return_value=Result(0,json.dumps({'services':{'app':{'image':'nginx:1.28'}}}))) as run:
                audit_compose(p)
                self.assertIn('--no-interpolate',run.call_args.args[0])
                self.assertIn('--format',run.call_args.args[0])

    def test_invalid_source_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'compose.yml';p.write_text('services: {}')
            q=Path(td)/'link.yml';q.symlink_to(p)
            with self.assertRaises(ValueError):audit_compose(q)
