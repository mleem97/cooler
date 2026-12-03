import io
import tarfile
import unittest
from unittest.mock import patch
from cooler import coolify_cli
from cooler import cli
from cooler.updater import UpdateError

class OfficialCLITests(unittest.TestCase):
    def test_upstream_filename(self):
        self.assertEqual(coolify_cli.filename_for('v1.11.0','x86_64','Linux'),'coolify-cli_1.11.0_linux_amd64.tar.gz')
        self.assertEqual(coolify_cli.filename_for('v1.11.0','aarch64','Linux'),'coolify-cli_1.11.0_linux_arm64.tar.gz')
        with self.assertRaises(UpdateError):coolify_cli.filename_for('v1.11.0','mips','Linux')
        with self.assertRaises(UpdateError):coolify_cli.filename_for('v1.11.0-rc.2','x86_64','Linux')

    def _tar(self,name='coolify',kind='file',content=b'\x7fELF' + b'\x00'*32):
        data=io.BytesIO()
        with tarfile.open(fileobj=data,mode='w:gz') as arc:
            item=tarfile.TarInfo(name)
            if kind=='symlink':
                item.type=tarfile.SYMTYPE;item.linkname='/etc/shadow';arc.addfile(item)
            else:
                item.size=len(content);arc.addfile(item,io.BytesIO(content))
        return data.getvalue()

    def test_binary_allowlist(self):
        self.assertTrue(coolify_cli.extract_binary(self._tar()).startswith(b'\x7fELF'))
        for name,kind,content in [('coolify','symlink',b''),('../coolify','file',b'\x7fELF'),('bin/bash','file',b'\x7fELF'),('coolify','file',b'evil')]:
            with self.assertRaises(UpdateError): coolify_cli.extract_binary(self._tar(name,kind,content))

    def test_installer_is_not_called_without_confirmation(self):
        with patch.object(cli,'command_exists',return_value=False),patch('sys.stdin.isatty',return_value=False),patch.object(coolify_cli,'install') as installer:
            with self.assertRaises(RuntimeError):cli.official_coolify(['install-cli','--user'])
            installer.assert_not_called()

    def test_install_cli_read_only_check(self):
        with patch.object(coolify_cli,'install',return_value='Upstream v1.11.0') as installer:
            self.assertEqual(cli.official_coolify(['install-cli','--check']),0)
            installer.assert_called_once_with(user=False,check=True)
