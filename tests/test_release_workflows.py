"""Regression guards for main-only verified release promotion."""
from pathlib import Path
import unittest
import cooler

ROOT = Path(__file__).resolve().parents[1]

class ReleasePromotionTests(unittest.TestCase):
    def test_promoter_requires_both_main_push_checks(self):
        src = (ROOT / '.github/workflows/release-promotion.yml').read_text()
        for expected in ('Static security and supply-chain checks', 'Cooler CI',
                         'workflow_run:', 'workflow_dispatch:', 'head_sha=',
                         '.head_branch == "main"', '.conclusion == "success"',
                         'test "$(git rev-parse HEAD)" = "$head_sha"'):
            self.assertIn(expected, src)
        self.assertIn("Dispatching verified release build to recover an unpublished tag.", src)
        self.assertIn("Release $tag is already published but main has advanced", src)
        self.assertIn("exit 1", src)
        self.assertNotIn('pull_request_target:', src)
        self.assertNotIn('force: true', src)

    def test_release_build_is_ref_restricted_and_attested(self):
        release = (ROOT / '.github/workflows/release.yml').read_text()
        for expected in ('workflow_dispatch:', "startsWith(github.ref, 'refs/tags/v')",
                         'gh attestation verify', '--verify-tag',
                         'sha256sum --strict --check SHA256SUMS'):
            self.assertIn(expected, release)

    def test_version_consistency(self):
        version = (ROOT / 'VERSION').read_text().strip()
        meta = (ROOT / 'pyproject.toml').read_text()
        self.assertEqual(cooler.__version__, version)
        self.assertIn(f'version = "{version}"', meta)

if __name__ == '__main__':
    unittest.main()
