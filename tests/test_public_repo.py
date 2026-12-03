# SPDX-License-Identifier: Apache-2.0
"""Public release metadata and reproducibility regression checks."""
from pathlib import Path
import hashlib
import tempfile
import unittest
from scripts.package import package
from cooler.completions import generate
from cooler.cli import parser

ROOT=Path(__file__).resolve().parents[1]

class PublicRepoTests(unittest.TestCase):
    def test_license_notice_and_ai_contract(self):
        self.assertIn('Apache License', (ROOT/'LICENSE').read_text()[:100])
        self.assertIn('Cooler contributors',(ROOT/'NOTICE').read_text())
        self.assertIn('Coolify', (ROOT/'AGENTS.md').read_text())
        self.assertTrue((ROOT/'.github/copilot-instructions.md').exists())
        self.assertTrue((ROOT/'.forgejo/workflows/ci.yml').exists())
        self.assertTrue((ROOT/'.github/workflows/security.yml').exists())

    def test_archive_reproducibility(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            digest1=hashlib.sha256(package(ROOT,Path(a)).read_bytes()).hexdigest()
            digest2=hashlib.sha256(package(ROOT,Path(b)).read_bytes()).hexdigest()
        self.assertEqual(digest1,digest2)

    def test_sharing_completion_all_shells(self):
        for shell in ('bash','zsh','fish'):
            text=generate(shell)
            self.assertIn('sharing',text)
            self.assertIn('approve',text)
            self.assertIn('revoke',text)
        opts=parser().parse_args(['sharing','list','--json'])
        self.assertEqual(opts.sharing_cmd,'list')

if __name__=='__main__':unittest.main()
