import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from cooler import updater


class UpdateSafetyTests(unittest.TestCase):
    def test_validate_repositories(self):
        for name in ('org/cooler','mleem97/cooler','abc_1/test.repo'):
            self.assertEqual(updater.repo_name(name), name)
        for name in ('', '../cooler', 'one', 'https://github.com/x/y', 'x/y/z', 'x/../../a', 'a/@b'):
            with self.assertRaises(updater.UpdateError): updater.repo_name(name)

    def test_semver_only_stable(self):
        self.assertEqual(updater.version_parts('v1.2.3'), (1,2,3))
        self.assertEqual(updater.version_parts('10.0.45'), (10,0,45))
        for value in ('v1.0.0-beta.2','latest','v01.0.0','1.2','1.2.3-rc1'):
            with self.assertRaises(updater.UpdateError): updater.version_parts(value)

    def test_https_allowlist(self):
        updater.validate_url('https://api.github.com/repos/a/b/releases/latest')
        updater.validate_url('https://release-assets.githubusercontent.com/file?token=redacted')
        for bad in ('http://github.com/a','https://github.com.evil.test/a','https://evil/github/a','file:///etc/passwd','https://user@github.com/file','https://github.com:444/file'):
            with self.assertRaises(updater.UpdateError): updater.validate_url(bad)

    def test_release_asset_pinning(self):
        obj={'tag_name':'v1.0.0','assets':[
            {'name':'cooler-v1.0.0.tar.gz', 'browser_download_url':'https://github.com/me/cooler/releases/download/v1.0.0/cooler-v1.0.0.tar.gz','digest':'sha256:'+ 'a'*64},
            {'name':'SHA256SUMS', 'browser_download_url':'https://github.com/me/cooler/releases/download/v1.0.0/SHA256SUMS','digest':'sha256:'+ 'b'*64}]}
        tar,sums,filename=updater.select_assets(obj,'me/cooler')
        self.assertEqual(filename,'cooler-v1.0.0.tar.gz')
        other=dict(obj); other['assets']=[dict(obj['assets'][0],browser_download_url='https://github.com/other/cooler/releases/download/v1.0.0/cooler-v1.0.0.tar.gz'),obj['assets'][1]]
        with self.assertRaises(updater.UpdateError): updater.select_assets(other,'me/cooler')

    def test_double_checksum(self):
        blob=b'archive bytes'
        digest=hashlib.sha256(blob).hexdigest()
        checksum=(digest+'  cooler-v1.0.0.tar.gz\n').encode()
        one={'digest':'sha256:'+digest}
        two={'digest':'sha256:'+hashlib.sha256(checksum).hexdigest()}
        updater.verify_release_bytes(blob,checksum,one,two,'cooler-v1.0.0.tar.gz')
        with self.assertRaises(updater.UpdateError):
            updater.verify_release_bytes(blob+b'!broken',checksum,one,two,'cooler-v1.0.0.tar.gz')
        with self.assertRaises(updater.UpdateError):
            updater.verify_release_bytes(blob,checksum,one,{'digest':'sha256:'+'1'*64},'cooler-v1.0.0.tar.gz')

    def _tar(self, items):
        file=io.BytesIO()
        with tarfile.open(fileobj=file,mode='w:gz') as t:
            for name, kind, data in items:
                tarinfo=tarfile.TarInfo(name)
                if kind=='symlink':
                    tarinfo.type=tarfile.SYMTYPE
                    tarinfo.linkname='/etc/shadow'
                    t.addfile(tarinfo)
                else:
                    tarinfo.size=len(data)
                    t.addfile(tarinfo,io.BytesIO(data))
        return file.getvalue()

    def test_tar_rejects_traversal(self):
        for path in ('../etc/cron.d/oops','/etc/passwd','cooler-v1.0.0/../../root/evil','other/file'):
            with tempfile.TemporaryDirectory() as td:
                with self.assertRaises(updater.UpdateError):
                    updater.extract_verified_archive(self._tar([(path,'file',b'x')]), Path(td), 'v1.0.0')

    def test_tar_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            blob=self._tar([('cooler-v1.0.0/owned','symlink',b'')])
            with self.assertRaises(updater.UpdateError): updater.extract_verified_archive(blob,Path(td),'v1.0.0')

    def test_tar_rejects_duplicate_file(self):
        with tempfile.TemporaryDirectory() as td:
            blob=self._tar([('cooler-v1.0.0/a','file',b'x'),('cooler-v1.0.0/a','file',b'x')])
            with self.assertRaises(updater.UpdateError): updater.extract_verified_archive(blob,Path(td),'v1.0.0')

    def test_no_remote_request_for_equal_version(self):
        info={'tag_name':'v0.1.0','draft':False,'prerelease':False}
        with patch.object(updater,'release_info',return_value=info):
            self.assertIn('already',updater.update(check=False))

    def test_rate_limit_falls_back_to_public_https_release(self):
        info = {
            "tag_name": "v9.9.9", "draft": False, "prerelease": False,
            "_anonymous_no_api": True, "assets": [],
        }
        with patch.object(updater, "release_info", side_effect=updater.UpdateError("HTTP Error 403: rate limit exceeded")), \
             patch.object(updater, "anonymous_release_info", return_value=info) as fallback:
            self.assertIn("Update available", updater.update(check=True))
            fallback.assert_called_once()

    def test_api_404_falls_back_to_public_https_release(self):
        # A stale installation or an intermediary can return 404 for the API.
        # The public redirect still has to resolve to a trusted stable tag.
        info = {
            "tag_name": "v9.9.9", "draft": False, "prerelease": False,
            "_anonymous_no_api": True, "assets": [],
        }
        with patch.object(updater, "release_info", side_effect=updater.UpdateError("Failed to download GitHub release: HTTP Error 404: Not Found")), \
             patch.object(updater, "anonymous_release_info", return_value=info) as fallback:
            self.assertIn("Update available", updater.update(check=True))
            fallback.assert_called_once_with(updater.DEFAULT_RELEASE_REPO)

    def test_api_404_does_not_accept_missing_public_release(self):
        with patch.object(updater, "release_info", side_effect=updater.UpdateError("HTTP Error 404: Not Found")), \
             patch.object(updater, "anonymous_release_info", side_effect=updater.UpdateError("No verified public release")):
            with self.assertRaisesRegex(updater.UpdateError, "No verified public release"):
                updater.update(check=True)

    def test_unauthenticated_checksum_rejects_mismatch(self):
        digest = hashlib.sha256(b"payload").hexdigest()
        updater.verify_public_checksum(b"payload", f"{digest}  file.tar.gz\n".encode(), "file.tar.gz")
        with self.assertRaises(updater.UpdateError):
            updater.verify_public_checksum(b"tampered", f"{digest}  file.tar.gz\n".encode(), "file.tar.gz")
        with self.assertRaises(updater.UpdateError):
            updater.verify_public_checksum(b"payload", f"{digest}  other.tar.gz\n".encode(), "file.tar.gz")

    def test_public_release_discovery_rejects_unexpected_redirect(self):
        from types import SimpleNamespace
        class Response:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return None
            def geturl(self):
                return "https://evil.example/release/tag/v9.9.9"
        with patch.object(updater, "build_opener", return_value=SimpleNamespace(open=lambda *_a, **_kw: Response())):
            with self.assertRaises(updater.UpdateError):
                updater.anonymous_release_info("mleem97/cooler")

    def test_new_release_check_does_not_download_archive(self):
        info={'tag_name':'v9.9.9','draft':False,'prerelease':False}
        with patch.object(updater,'release_info',return_value=info),patch.object(updater,'download') as fetch:
            self.assertIn('Update available',updater.update(check=True))
            fetch.assert_not_called()

    def test_provenance_uses_anonymous_sigstore_verifier(self):
        with patch.object(updater, 'verify_release') as verify:
            updater.verify_provenance(
                Path('/tmp/cooler-v1.2.3.tar.gz'), 'me/cooler', 'v1.2.3',
                b'example-bundle', 'a' * 64, Path('/opt/cooler'))
        verify.assert_called_once()

    def test_update_never_extracts_unverified_artifact(self):
        from types import SimpleNamespace
        info = {'tag_name': 'v1.2.3', 'draft': False, 'prerelease': False}
        archive = {'browser_download_url': 'https://github.com/archive'}
        sums = {'browser_download_url': 'https://github.com/sums'}
        with patch.object(updater, 'release_info', return_value=info), \
             patch.object(updater, 'installation_prefix', return_value=(Path('/opt/cooler'), True)), \
             patch.object(updater, 'select_assets', return_value=(archive, sums, 'cooler-v1.2.3.tar.gz')), \
             patch.object(updater, 'download', return_value=b'fixture'), \
             patch.object(updater, 'verify_release_bytes'), \
             patch.object(updater, '_asset', return_value={'browser_download_url': 'https://github.com/provenance'}), \
             patch.object(updater, '_github_digest', return_value='b' * 64), \
             patch.object(updater, 'verify_provenance', side_effect=updater.UpdateError('verification failed')), \
             patch.object(updater, 'extract_verified_archive') as extract:
            with self.assertRaisesRegex(updater.UpdateError, 'verification failed'):
                updater.update(require_attestation=False)
            extract.assert_not_called()

    def test_failed_crypto_verification_prevents_extraction(self):
        with patch.object(updater, 'verify_release', side_effect=updater.ProvenanceError('not signed')):
            with self.assertRaisesRegex(updater.UpdateError, 'not signed'):
                updater.verify_provenance(
                    Path('/tmp/archive.tar.gz'), 'me/cooler', 'v1.2.3',
                    b'fake', 'f' * 64, Path('/opt/cooler'))
