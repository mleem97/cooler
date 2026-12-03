"""Release automation must be fail-closed and use the exact verified main SHA."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ReleasePromotionTests(unittest.TestCase):
    def test_promoter_requires_both_main_push_checks(self):
        src = (ROOT / '.github/workflows/release-promotion.yml').read_text()
        self.assertIn('Static security and supply-chain checks', src)
        self.assertIn('Cooler CI', src)
        self.assertIn('workflow_run:', src)
        self.assertIn('workflow_dispatch:', src)
        self.assertIn('head_sha=', src)
        self.assertIn('.head_branch == "main"', src)
        self.assertIn('.conclusion == "success"', src)
        self.assertIn('test "$(git rev-parse HEAD)" = "$head_sha"', src)
        self.assertNotIn('pull_request_target:', src)
        self.assertNotIn('force: true', src)

    def test_release_build_is_ref_restricted_and_attested(self):
        release = (ROOT / '.github/workflows/release.yml').read_text()
        self.assertIn('workflow_dispatch:', release)
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", release)
        self.assertIn('gh attestation verify', release)
        self.assertIn('--verify-tag', release)
        self.assertIn('sha256sum --strict --check SHA256SUMS', release)

    def test_version_consistency(self):
        import cooler
        import re
        version = (ROOT / 'VERSION').read_text().strip()
        meta = (ROOT / 'pyproject.toml').read_text()
        self.assertEqual(cooler.__version__, version)
        self.assertIsNotNone(re.search(r'(?m)^version = "' + re.escape(version) + r'"


if __name__ == '__main__':
    unittest.main()
, meta))


if __name__ == '__main__':
    unittest.main()
