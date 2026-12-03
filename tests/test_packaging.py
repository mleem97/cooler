import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

from cooler.updater import extract_verified_archive
from scripts.package import package

ROOT=Path(__file__).resolve().parents[1]

class PackagingTests(unittest.TestCase):
    def test_archive_has_valid_checksum_and_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=package(ROOT,Path(tmp))
            data=path.read_bytes()
            digest=hashlib.sha256(data).hexdigest()
            self.assertEqual((Path(tmp)/'SHA256SUMS').read_text(), f'{digest}  {path.name}\n')
            folder=extract_verified_archive(data,Path(tmp),'v0.1.0')
            p=subprocess.run(['python3',str(folder/'launcher.py'),'version'],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn('cooler 0.1.0',p.stdout)

    def test_shell_syntax(self):
        for script in ('install.sh','uninstall.sh','legacy/setup-coolify-proxy.sh','legacy/install-observability.sh'):
            p=subprocess.run(['bash','-n',str(ROOT/script)],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,script+' '+p.stderr)
