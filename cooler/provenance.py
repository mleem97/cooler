# SPDX-License-Identifier: Apache-2.0
"""Anonymous verification of public GitHub Actions SLSA/Sigstore attestations.

No GitHub CLI, login, API token, credential files or host Docker socket.
Sigstore is installed into a private, version-pinned virtual environment when
a verified update is explicitly requested. Untrusted artifacts fail closed.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

from .runtime import run

SIGSTORE_VERSION = "4.5.0"
PREDICATE = "https://slsa.dev/provenance/v1"
MAX_BUNDLE = 4 * 1024 * 1024


class ProvenanceError(RuntimeError):
    pass


def _safe_prefix(prefix: Path) -> None:
    if prefix.is_symlink() or not prefix.is_dir():
        raise ProvenanceError("Untrusted Cooler installation prefix")
    s = prefix.stat()
    if s.st_uid != os.geteuid() or s.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ProvenanceError("Cooler prefix must belong to installer and not be group/world writable")


def _isolated_environment(home: Path) -> dict[str, str]:
    # The verifier checks public signed artifacts. It never needs a GitHub token,
    # ambient OIDC token, custom Python packages or user pip configuration.
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(home),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "PYTHONNOUSERSITE": "1",
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INPUT": "1",
        "LANG": "C.UTF-8",
    }


def ensure_verifier(prefix: Path) -> Path:
    """Install isolated Sigstore only on explicit update (never on --check).

    Uses public PyPI over TLS and a pinned top-level verifier version.
    An installation failure never installs an unverified Cooler archive.
    """
    if sys.version_info < (3, 11):
        raise ProvenanceError(
            "Anonymous Sigstore verifier requires Python 3.11+. "
            "Install Python 3.11+ or use the signed release on a supported host."
        )
    _safe_prefix(prefix)
    parent = prefix / "verifiers"
    if parent.is_symlink():
        raise ProvenanceError("Verifier directory must not be a symlink")
    parent.mkdir(mode=0o700, exist_ok=True)
    if parent.stat().st_uid != os.geteuid() or parent.stat().st_mode & 0o022:
        raise ProvenanceError("Untrusted verifier directory permissions")
    home = parent / ("sigstore-" + SIGSTORE_VERSION)
    binary = home / "bin" / "sigstore"
    if home.exists() or home.is_symlink():
        if home.is_symlink() or not binary.is_file() or binary.is_symlink():
            raise ProvenanceError("Unexpected Sigstore verifier installation")
        check = run([str(binary), "--version"], timeout=15, env=_isolated_environment(parent))
        if check.code or SIGSTORE_VERSION not in check.out + check.err:
            raise ProvenanceError("Installed Sigstore verifier is not the pinned version")
        return binary
    # Use a fixed stable target so venv console shebangs remain valid.
    # This is created only after the staging setup has proven dependencies.
    home.mkdir(mode=0o700)
    try:
        env = _isolated_environment(home)
        create = run([sys.executable, "-m", "venv", str(home)], timeout=90, env=env)
        if create.code:
            # Debian/Ubuntu split ensurepip into a version-specific venv package.
            # Preserve the subprocess diagnostic instead of hiding it.
            diagnostic = (create.err or create.out).strip()[-600:]
            diagnostic = re.sub(r"(?i)(bearer\s+)\S+", r"\1[redacted]", diagnostic)
            diagnostic = re.sub(
                r"(?i)(token|secret|password|api[_-]?key)\s*[:=]\s*\S+",
                r"\1=[redacted]", diagnostic,
            )
            hint = (
                f" Check that Python {sys.version_info.major}.{sys.version_info.minor} "
                "has a working venv/ensurepip installation "
                "(on Debian/Ubuntu, install the matching pythonX.Y-venv package)."
            )
            raise ProvenanceError(
                "Cannot create verifier environment." + hint +
                (" Python venv reported: " + diagnostic if diagnostic else "")
            )
        py = home / "bin" / "python"
        install = run([
            str(py), "-m", "pip", "--isolated", "install", "--no-input",
            "--no-cache-dir", "--only-binary=:all:",
            "--index-url", "https://pypi.org/simple",
            "sigstore==" + SIGSTORE_VERSION,
        ], timeout=240, env=env)
        if install.code:
            raise ProvenanceError("Failed to provision isolated Sigstore: " + install.err[-450:])
        check = run([str(binary), "--version"], timeout=15, env=env)
        if check.code or SIGSTORE_VERSION not in check.out + check.err:
            raise ProvenanceError("Verifier self-check failed")
    except Exception:
        shutil.rmtree(home, ignore_errors=True)
        raise
    return binary


def _bundle_candidates(blob: bytes, filename: str, expected_digest: str) -> list[dict]:
    if len(blob) > MAX_BUNDLE or not blob:
        raise ProvenanceError("Missing or oversized signed release attestation")
    try:
        rows = [json.loads(row) for row in blob.decode("utf-8").splitlines() if row.strip()]
    except (ValueError, UnicodeDecodeError) as exc:
        raise ProvenanceError("Malformed Sigstore JSONL bundle") from exc
    selected: list[dict] = []
    for row in rows:
        candidate = row.get("bundle", row) if isinstance(row, dict) else None
        if not isinstance(candidate, dict):
            raise ProvenanceError("Malformed Sigstore bundle record")
        envelope = candidate.get("dsseEnvelope")
        if not isinstance(envelope, dict):
            continue
        try:
            statement = json.loads(base64.b64decode(envelope["payload"], validate=True))
        except (ValueError, KeyError, TypeError, binascii.Error) as exc:
            raise ProvenanceError("Malformed signed DSSE statement") from exc
        if not isinstance(statement, dict) or statement.get("predicateType") != PREDICATE:
            continue
        if any(isinstance(item, dict) and item.get("name") == filename
               and isinstance(item.get("digest"), dict)
               and item["digest"].get("sha256") == expected_digest
               for item in statement.get("subject", [])):
            selected.append(candidate)
    if not selected:
        raise ProvenanceError("Signed release attestation does not cover this archive and SLSA predicate")
    return selected


def verify_release(
    artifact: Path, repo: str, tag: str, bundle_data: bytes, bundle_digest: str,
    prefix: Path,
) -> None:
    """Require public keyless signature, exact workflow/ref, SLSA predicate and artifact hash."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ProvenanceError("Invalid trusted GitHub repository")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ProvenanceError("Invalid stable version tag")
    if hashlib.sha256(bundle_data).hexdigest() != bundle_digest:
        raise ProvenanceError("Sigstore bundle SHA256 differs from release asset metadata")
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    candidates = _bundle_candidates(bundle_data, artifact.name, digest)
    verifier = ensure_verifier(prefix)
    identity = f"https://github.com/{repo}/.github/workflows/release.yml@refs/tags/{tag}"
    last_failure = "unknown verifier error"
    with tempfile.TemporaryDirectory(prefix="cooler-sigstore-") as directory:
        root = Path(directory)
        for index, candidate in enumerate(candidates):
            bundle = root / f"bundle-{index}.json"
            bundle.write_text(json.dumps(candidate, separators=(",", ":"), sort_keys=True))
            bundle.chmod(0o600)
            result = run([
                str(verifier), "verify", "github", str(artifact),
                "--bundle", str(bundle),
                "--cert-identity", identity,
                "--repository", repo,
                "--ref", "refs/tags/" + tag,
            ], timeout=120, env=_isolated_environment(root))
            if result.code == 0:
                return
            # This verifier runs with an isolated, credential-free environment.
            # Still redact tokens from tool output before displaying diagnostics.
            reason = (result.err or result.out).strip()[-900:] or "No verifier diagnostics available"
            reason = re.sub(r"(?i)(bearer\s+)\S+", r"\1[redacted]", reason)
            reason = re.sub(r"(?i)(token|secret|password|api[_-]?key)\s*[:=]\s*\S+",
                            r"\1=[redacted]", reason)
            last_failure = reason.replace("\n", " ")[:500]
    raise ProvenanceError(
        "Cryptographic Sigstore verification failed; previous Cooler version "
        "unchanged. Check Python/venv, Sigstore trust root, release tag and "
        "the verified workflow identity. Verifier: " + last_failure
    )
