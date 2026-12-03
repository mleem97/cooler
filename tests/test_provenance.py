"""Sigstore verification must never require gh, OAuth or reusable credentials."""
import base64
from collections import namedtuple
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cooler import provenance
from cooler.runtime import Result

# Keep the environment-provisioning tests deterministic on the Python 3.10 CI job.
SupportedPython = namedtuple("SupportedPython", "major minor micro")
SUPPORTED_PYTHON = SupportedPython(3, 11, 0)


class AnonymousProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "cooler-v0.5.2.tar.gz"
        self.archive.write_bytes(b"test-release-archive")
        self.digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def bundle(self, *, digest=None, predicate=None, name=None):
        subject = {"name": name or self.archive.name,
                   "digest": {"sha256": digest or self.digest}}
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": predicate or provenance.PREDICATE,
            "subject": [subject],
            "predicate": {"buildDefinition": {"buildType": "https://example.test/ci"}},
        }
        candidate = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "dsseEnvelope": {
                "payloadType": "application/vnd.in-toto+json",
                "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
                "signatures": [{"sig": "dummy-test-signature"}],
            },
            "verificationMaterial": {"tlogEntries": []},
        }
        return (json.dumps({"bundle": candidate}) + "\n").encode()

    def test_exact_identity_repo_ref_and_no_credentials(self):
        bundle = self.bundle()
        with patch.object(provenance, "ensure_verifier",
                          return_value=Path("/trusted/sigstore")) as installer, \
             patch.object(provenance, "run",
                          return_value=Result(0, "verified", "")) as invoke:
            provenance.verify_release(self.archive, "mleem97/cooler", "v0.5.2",
                                      bundle, hashlib.sha256(bundle).hexdigest(),
                                      self.root)
        installer.assert_called_once_with(self.root)
        args, kwargs = invoke.call_args
        command = args[0]
        self.assertEqual(command[0], "/trusted/sigstore")
        self.assertEqual(command[1:3], ["verify", "github"])
        self.assertIn("https://github.com/mleem97/cooler/.github/workflows/release.yml@refs/tags/v0.5.2", command)
        self.assertIn("refs/tags/v0.5.2", command)
        self.assertIn("mleem97/cooler", command)
        self.assertNotIn("gh", command)
        self.assertFalse(any("TOKEN" in x or "GITHUB" in x or "GH_" in x
                             for x in kwargs["env"]))

    def test_bad_release_digest_fails_before_invoking_verifier(self):
        bundle = self.bundle(digest="0" * 64)
        with patch.object(provenance, "ensure_verifier") as installer:
            with self.assertRaises(provenance.ProvenanceError):
                provenance.verify_release(self.archive, "mleem97/cooler", "v0.5.2",
                                          bundle, hashlib.sha256(bundle).hexdigest(), self.root)
            installer.assert_not_called()

    def test_wrong_predicate_fails(self):
        bundle = self.bundle(predicate="https://example.test/not-a-slsa-provenance")
        with self.assertRaises(provenance.ProvenanceError):
            provenance.verify_release(self.archive, "mleem97/cooler", "v0.5.2",
                                      bundle, hashlib.sha256(bundle).hexdigest(), self.root)

    def test_wrong_bundle_digest_fails(self):
        bundle = self.bundle()
        with self.assertRaisesRegex(provenance.ProvenanceError, "SHA256"):
            provenance.verify_release(self.archive, "mleem97/cooler", "v0.5.2",
                                      bundle, "0" * 64, self.root)

    def test_wrong_name_fails(self):
        bundle = self.bundle(name="other.tar.gz")
        with self.assertRaises(provenance.ProvenanceError):
            provenance.verify_release(self.archive, "mleem97/cooler", "v0.5.2",
                                      bundle, hashlib.sha256(bundle).hexdigest(), self.root)

    def test_unsigned_malformed_payload_fails(self):
        bundle = b'{"bundle":{"dsseEnvelope":{"payload":"****"}}}\n'
        with self.assertRaises(provenance.ProvenanceError):
            provenance.verify_release(self.archive, "mleem97/cooler", "v0.5.2",
                                      bundle, hashlib.sha256(bundle).hexdigest(), self.root)

    def test_invalid_crypto_verdict_blocks_release(self):
        bundle = self.bundle()
        with patch.object(provenance, "ensure_verifier", return_value=Path("/trusted/sigstore")), \
             patch.object(provenance, "run", return_value=Result(1, "", "invalid certificate")):
            with self.assertRaisesRegex(provenance.ProvenanceError, "Cryptographic"):
                provenance.verify_release(self.archive, "mleem97/cooler", "v0.5.2",
                                          bundle, hashlib.sha256(bundle).hexdigest(), self.root)

    def test_venv_failure_reports_actionable_error_and_cleans_up(self):
        from cooler.runtime import Result
        with patch.object(provenance.sys, "version_info", SUPPORTED_PYTHON), \
             patch.object(provenance, "run",
                          return_value=Result(1, "", "ensurepip is not available")):
            with self.assertRaises(provenance.ProvenanceError) as raised:
                provenance.ensure_verifier(self.root)
        self.assertIn("ensurepip", str(raised.exception))
        self.assertIn("pythonX.Y-venv", str(raised.exception))
        self.assertFalse((self.root / "verifiers" /
                          ("sigstore-" + provenance.SIGSTORE_VERSION)).exists())

    def test_venv_error_redacts_credentials(self):
        from cooler.runtime import Result
        with patch.object(provenance.sys, "version_info", SUPPORTED_PYTHON), \
             patch.object(provenance, "run",
                          return_value=Result(1, "", "token=do-not-leak")):
            with self.assertRaises(provenance.ProvenanceError) as raised:
                provenance.ensure_verifier(self.root)
        self.assertNotIn("do-not-leak", str(raised.exception))

    def test_unsupported_python_fails_before_creating_verifier(self):
        with patch.object(provenance.sys, "version_info", SupportedPython(3, 10, 0)), \
             patch.object(provenance, "run") as invoke:
            with self.assertRaisesRegex(provenance.ProvenanceError, "Python 3.11\\+"):
                provenance.ensure_verifier(self.root)
            invoke.assert_not_called()
        self.assertFalse((self.root / "verifiers").exists())

    def test_prefix_rejects_world_writable(self):
        self.root.chmod(0o777)
        with self.assertRaises(provenance.ProvenanceError):
            provenance.ensure_verifier(self.root)


if __name__ == "__main__":
    unittest.main()
