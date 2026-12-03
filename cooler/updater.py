"""GitHub stable-release updater. No arbitrary URL execution or archive path traversal."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tarfile
import tempfile
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import __version__, DEFAULT_RELEASE_REPO
from .runtime import run
from .provenance import verify_release, ProvenanceError

REPO_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,80}/[A-Za-z0-9][A-Za-z0-9_.-]{0,80}$")
VERSION_PATTERN = re.compile(r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ALLOWED_HOSTS = frozenset({"api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"})
MAX_METADATA = 4 * 1024 * 1024
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_EXTRACTED = 96 * 1024 * 1024


class UpdateError(RuntimeError):
    pass


def repo_name(name: str) -> str:
    if not REPO_PATTERN.fullmatch(name) or name.startswith("."):
        raise UpdateError("Repository must be a GitHub owner/repository identifier")
    return name


def version_parts(version: str) -> tuple[int, int, int]:
    match = VERSION_PATTERN.fullmatch(version)
    if not match:
        raise UpdateError(f"Not a stable semver tag: {version}")
    return tuple(int(x) for x in match.groups())


def validate_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS or parsed.username or parsed.password or parsed.port or parsed.fragment:
        raise UpdateError("Unexpected HTTP download URL/host")


class SafeRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url: str, max_bytes: int) -> bytes:
    validate_url(url)
    opener = build_opener(SafeRedirects)
    headers = {"User-Agent": "cooler/" + __version__, "Accept": "application/vnd.github+json" if "api.github.com" in url else "application/octet-stream"}
    req = Request(url, headers=headers)
    try:
        with opener.open(req, timeout=35) as res:
            total = bytearray()
            while True:
                chunk = res.read(min(1024 * 1024, max_bytes + 1 - len(total)))
                if not chunk:
                    break
                total.extend(chunk)
                if len(total) > max_bytes:
                    raise UpdateError("Download exceeds size limit")
            return bytes(total)
    except UpdateError:
        raise
    except Exception as exc:
        raise UpdateError(f"Failed to download GitHub release: {exc}") from exc


def release_info(repository: str) -> dict:
    repository = repo_name(repository)
    raw = download(f"https://api.github.com/repos/{repository}/releases/latest", MAX_METADATA)
    try:
        obj = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise UpdateError("Invalid GitHub release metadata") from exc
    if not isinstance(obj, dict) or obj.get("draft") or obj.get("prerelease"):
        raise UpdateError("No published stable GitHub release")
    version_parts(str(obj.get("tag_name", "")))
    return obj


def anonymous_release_info(repository: str) -> dict:
    """Discover the official latest stable release without GitHub API quotas.

    Checks the GitHub-hosted /releases/latest HTTPS redirect. The constructed
    assets have NO trusted API digest; later the real Sigstore signature binds
    the artifact bytes to the exact release workflow and tag.
    """
    repository = repo_name(repository)
    url = f"https://github.com/{repository}/releases/latest"
    validate_url(url)
    try:
        req = Request(url, method="HEAD", headers={"User-Agent": "cooler/" + __version__})
        with build_opener(SafeRedirects).open(req, timeout=30) as res:
            final = urlparse(res.geturl())
    except Exception as exc:
        raise UpdateError(f"Cannot discover public stable GitHub release: {exc}") from exc
    prefix = f"/{repository}/releases/tag/"
    if final.scheme != "https" or final.hostname != "github.com" or not final.path.startswith(prefix) or final.query or final.fragment:
        raise UpdateError("GitHub latest release redirected to an unexpected URL")
    tag = final.path[len(prefix):]
    if "/" in tag or not tag.startswith("v"):
        raise UpdateError("Unexpected GitHub stable release tag")
    version_parts(tag)
    names = (f"cooler-{tag}.tar.gz", "SHA256SUMS", "provenance.sigstore.jsonl")
    assets = [
        {"name": name, "browser_download_url": f"https://github.com/{repository}/releases/download/{tag}/{name}"}
        for name in names
    ]
    return {"tag_name": tag, "draft": False, "prerelease": False,
            "_anonymous_no_api": True, "assets": assets}


def verify_public_checksum(data: bytes, checksums: bytes, filename: str) -> None:
    """Verify archive against public checksum manifest before signed provenance."""
    try:
        lines = checksums.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise UpdateError("Invalid public SHA256SUMS encoding") from exc
    expected = []
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if match and match.group(2) == filename:
            expected.append(match.group(1))
    if expected != [hashlib.sha256(data).hexdigest()]:
        raise UpdateError("Public release checksum does not match archive")


def _asset(obj: dict, exact_name: str, repo: str) -> dict:
    candidates = [x for x in obj.get("assets", []) if isinstance(x, dict) and x.get("name") == exact_name]
    if len(candidates) != 1:
        raise UpdateError(f"Release asset missing/ambiguous: {exact_name}")
    asset = candidates[0]
    url = asset.get("browser_download_url", "")
    validate_url(url)
    path = urlparse(url).path
    # Browser links must point to the owner/repo and exact stable tag.
    if not path.startswith(f"/{repo}/releases/download/{obj['tag_name']}/") or path.rsplit("/", 1)[-1] != exact_name:
        raise UpdateError("Asset URL does not match chosen repository, tag and file")
    return asset


def _github_digest(asset: dict) -> str:
    digest = str(asset.get("digest", ""))
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise UpdateError("GitHub release asset has no valid SHA256 digest; update refused")
    return digest.partition(":")[2]


def select_assets(release: dict, repo: str) -> tuple[dict, dict, str]:
    tag = release["tag_name"]
    version_parts(tag)
    basename = f"cooler-{tag}.tar.gz"
    archive = _asset(release, basename, repo)
    sums = _asset(release, "SHA256SUMS", repo)
    return archive, sums, basename


def verify_release_bytes(data: bytes, checksums: bytes, archive_asset: dict, sums_asset: dict, filename: str) -> None:
    if hashlib.sha256(checksums).hexdigest() != _github_digest(sums_asset):
        raise UpdateError("SHA256SUMS metadata digest mismatch")
    computed = hashlib.sha256(data).hexdigest()
    if computed != _github_digest(archive_asset):
        raise UpdateError("Archive SHA256 does not match GitHub release asset digest")
    lines = checksums.decode("ascii", errors="strict").splitlines()
    matches = []
    for line in lines:
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if m and m.group(2) == filename:
            matches.append(m.group(1))
    if matches != [computed]:
        raise UpdateError("SHA256SUMS does not match downloaded archive")


def extract_verified_archive(blob: bytes, target: Path, version: str) -> Path:
    """Strict allow-list: files/dirs only, no symlinks, absolute paths or duplicate paths."""
    root_name = f"cooler-{version}"
    if not target.is_dir() or target.is_symlink():
        raise UpdateError("Extraction target must be an existing real directory")
    seen: set[str] = set()
    size = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) > 1600:
                raise UpdateError("Too many archive members")
            for member in members:
                path = PurePosixPath(member.name)
                if path.is_absolute() or any(p in ("", ".", "..") for p in path.parts):
                    raise UpdateError("Unsafe archive path")
                if path.parts[0] != root_name:
                    raise UpdateError("Unexpected release archive root")
                if member.name in seen:
                    raise UpdateError("Duplicate archive member")
                seen.add(member.name)
                if not (member.isdir() or member.isfile()):
                    raise UpdateError("Symlinks, hardlinks and device files are forbidden")
                if member.size < 0 or member.size > MAX_EXTRACTED:
                    raise UpdateError("Invalid member size")
                size += member.size
                if size > MAX_EXTRACTED:
                    raise UpdateError("Expanded archive exceeds size limit")
                dest = target.joinpath(*path.parts)
                if member.isdir():
                    dest.mkdir(parents=True, exist_ok=True)
                    dest.chmod(0o755)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    handle = archive.extractfile(member)
                    if not handle:
                        raise UpdateError("Archive file unreadable")
                    with dest.open("xb") as output:
                        shutil.copyfileobj(handle, output)
                    dest.chmod(0o644)
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise UpdateError(f"Cannot extract release: {exc}") from exc
    base = target / root_name
    expected = [base / "VERSION", base / "install.sh", base / "launcher.py", base / "cooler" / "cli.py"]
    if not all(p.is_file() for p in expected):
        raise UpdateError("Release missing required application files")
    if (base / "VERSION").read_text().strip() != version.lstrip("v"):
        raise UpdateError("Archive VERSION does not match its tag")
    return base


def installation_prefix() -> tuple[Path, bool]:
    installed_pkg = Path(__file__).resolve().parent
    version_dir = installed_pkg.parent
    if version_dir.parent.name != "releases" or not (version_dir / "launcher.py").is_file():
        raise UpdateError("Cooler is running from a checkout. Install it first with install.sh")
    prefix = version_dir.parent.parent
    system = prefix == Path("/opt/cooler")
    if not system and prefix != Path.home() / ".local" / "share" / "cooler":
        raise UpdateError("Unrecognized installation location")
    if system and os.geteuid() != 0:
        raise UpdateError("System update requires sudo cooler update")
    return prefix, system


def installed_version_from_link(prefix: Path, name: str) -> Path | None:
    link = prefix / name
    if not link.is_symlink():
        return None
    real = link.resolve(strict=False)
    release_dir = prefix / "releases"
    if real.parent != release_dir or not real.is_dir():
        raise UpdateError(f"Unexpected {name} symlink target")
    return real


def do_rollback() -> str:
    prefix, _ = installation_prefix()
    previous = installed_version_from_link(prefix, "previous")
    current = installed_version_from_link(prefix, "current")
    if not previous or not current or previous == current:
        raise UpdateError("No previous installed release to restore")
    tmp = prefix / ".rollback-next"
    if tmp.exists() or tmp.is_symlink():
        raise UpdateError("Temporary rollback path exists")
    os.symlink(previous, tmp)
    os.replace(tmp, prefix / "current")
    oldtmp = prefix / ".previous-next"
    os.symlink(current, oldtmp)
    os.replace(oldtmp, prefix / "previous")
    return f"Rolled back to {previous.name}; previous active version is retained for reversal"


def verify_provenance(
    archive_file: Path, repo: str, tag: str,
    bundle_data: bytes, bundle_digest: str, prefix: Path,
) -> None:
    """Verify anonymous GitHub Actions/SLSA provenance without gh or any token."""
    try:
        verify_release(archive_file, repo, tag, bundle_data, bundle_digest, prefix)
    except ProvenanceError as exc:
        raise UpdateError(str(exc)) from exc


def diagnose_installation() -> str:
    """Offline, read-only update diagnostics; never inspects or prints tokens."""
    import sys
    details = [
        f"Cooler version: {__version__}",
        f"Python version: {sys.version.split()[0]}",
        f"Python executable: {sys.executable}",
        f"Installed package: {Path(__file__).resolve()}",
        "Public GitHub releases: no gh CLI or GitHub token required",
        "Verification: Sigstore/SLSA mandatory; no unsigned fallback",
    ]
    try:
        prefix, system = installation_prefix()
    except UpdateError as error:
        details.append(f"Installation: {error}")
        return "\n".join(details)
    details.append(f"Installation: {'system' if system else 'user'} ({prefix})")
    for key in ("current", "previous"):
        try:
            path = installed_version_from_link(prefix, key)
            details.append(f"{key}: {path.name if path else 'not configured'}")
        except UpdateError as error:
            details.append(f"{key}: invalid ({error})")
    verifier = prefix / "verifiers" / "sigstore-4.5.0" / "bin" / "sigstore"
    details.append(f"Isolated verifier: {'present' if verifier.is_file() else 'not installed yet'}")
    details.append(f"Python >= 3.11 required for verifier: {sys.version_info >= (3, 11)}")
    details.append("Run 'cooler update --check' to compare against public latest stable.")
    return "\n".join(details)


def update(*, repo: str = DEFAULT_RELEASE_REPO, check: bool = False, require_attestation: bool = False) -> str:
    # Keep --require-attestation compatible; verification is now mandatory.
    repo_name(repo)
    try:
        info = release_info(repo)
    except UpdateError as exc:
        if not any(f"HTTP Error {status}" in str(exc) for status in (403, 404, 429)):
            raise
        # The public Release API has a shared unauthenticated rate limit.
        # Avoid prompting for GH_TOKEN: use GitHub's HTTPS latest-tag redirect.
        info = anonymous_release_info(repo)
    tag = str(info["tag_name"])
    now = version_parts(__version__)
    new = version_parts(tag)
    if new <= now:
        return f"Cooler {__version__} is already at/above latest stable {tag}."
    if check:
        return f"Current: v{__version__} | Latest stable on {repo}: {tag} | Update available."
    prefix, system = installation_prefix()
    archive_asset, sums_asset, filename = select_assets(info, repo)
    bundle_asset = _asset(info, "provenance.sigstore.jsonl", repo)
    data = download(archive_asset["browser_download_url"], MAX_ARCHIVE)
    sums = download(sums_asset["browser_download_url"], 1024 * 1024)
    bundle_data = download(bundle_asset["browser_download_url"], 4 * 1024 * 1024)
    if info.get("_anonymous_no_api"):
        verify_public_checksum(data, sums, filename)
        # When GitHub API metadata is unavailable, the independent Sigstore
        # signature binds the artifact SHA256; the public bundle is also
        # downloaded via TLS and hashed here before cryptographic verification.
        bundle_digest = hashlib.sha256(bundle_data).hexdigest()
    else:
        verify_release_bytes(data, sums, archive_asset, sums_asset, filename)
        bundle_digest = _github_digest(bundle_asset)
    with tempfile.TemporaryDirectory(prefix="cooler-update-") as temp_dir:
        location = Path(temp_dir)
        archive_file = location / filename
        archive_file.write_bytes(data)
        verify_provenance(archive_file, repo, tag, bundle_data, bundle_digest, prefix)
        folder = extract_verified_archive(data, location, tag)
        cmd = ["bash", str(folder / "install.sh"), "--system" if system else "--user"]
        result = run(cmd, timeout=120)
        if result.code:
            raise UpdateError("Installer failed; previous version should remain available: " + (result.err or result.out)[-1600:])
    # The installer switches only after offline preflight; smoke-test current executable.
    entry = prefix / "current" / "launcher.py"
    smoke = run(["python3", str(entry), "version"], timeout=15)
    if smoke.code != 0 or tag.lstrip("v") not in smoke.out:
        try:
            do_rollback()
        finally:
            raise UpdateError("New release failed post-install smoke test. Rollback attempted.")
    return f"Updated Cooler {__version__} → {tag}. Previous version retained for 'cooler rollback'."
