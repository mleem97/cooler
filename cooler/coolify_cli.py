"""Optional verified installer for the official upstream Coolify CLI.

This never uses curl|bash and never reads Coolify API tokens or changes contexts.
"""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import tarfile
import tempfile

from .updater import UpdateError, release_info, _asset, _github_digest, download
from .runtime import run

UPSTREAM = "coollabsio/coolify-cli"


def filename_for(tag: str, machine: str, system: str) -> str:
    if system != "Linux":
        raise UpdateError("Cooler host CLI installer currently supports Linux; use upstream installer for other systems")
    aliases = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    arch = aliases.get(machine)
    if not arch:
        raise UpdateError("Unsupported Coolify CLI architecture: " + machine)
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise UpdateError("Only stable upstream Coolify CLI releases supported")
    return f"coolify-cli_{tag[1:]}_linux_{arch}.tar.gz"


def extract_binary(blob: bytes) -> bytes:
    """Explicit tar allowlist; installed result must be one regular ELF binary."""
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        members=archive.getmembers()
        if len(members)>50:
            raise UpdateError("Upstream archive contains too many members")
        candidates=[]
        for member in members:
            raw=member.name
            normalized=PurePosixPath(raw)
            if (member.issym() or member.islnk() or member.isdev() or
                raw.startswith("/") or "\\" in raw or ".." in raw.split("/") or
                not (member.isfile() or member.isdir())):
                raise UpdateError("Unsafe upstream archive member")
            if member.isfile() and str(normalized)=="coolify":
                if member.size <= 0 or member.size > 80*1024*1024:
                    raise UpdateError("Unexpected official CLI binary size")
                f=archive.extractfile(member)
                if not f: raise UpdateError("CLI executable unreadable")
                candidates.append(f.read())
        if len(candidates)!=1:
            raise UpdateError("Expected exactly one 'coolify' executable in upstream release")
        binary=candidates[0]
        if not binary.startswith(b"\x7fELF"):
            raise UpdateError("Official Linux release does not contain an ELF binary")
        return binary


def install(*, user: bool, check: bool = False) -> str:
    if user and os.geteuid()==0:
        raise UpdateError("Do not use --user with sudo; run it under the intended user's account")
    if not user and os.geteuid()!=0 and not check:
        raise UpdateError("System-wide installation requires sudo")
    release=release_info(UPSTREAM)
    tag=release["tag_name"]
    name=filename_for(tag,platform.machine(),platform.system())
    asset=_asset(release,name,UPSTREAM)
    digest=_github_digest(asset)
    if check:
        return f"Latest stable official Coolify CLI: {tag} ({name}); GitHub asset sha256:{digest}"
    dest=Path.home()/'.local/bin/coolify' if user else Path('/usr/local/bin/coolify')
    dest.parent.mkdir(parents=True,exist_ok=True)
    if dest.is_symlink() or (dest.exists() and not dest.is_file()):
        raise UpdateError("Refusing to overwrite an unexpected Coolify CLI destination")
    if dest.exists():
        old=run([str(dest),'version'],timeout=8)
        if old.code:
            raise UpdateError("Destination already contains an unrecognized/unhealthy executable. Not replacing it")
    blob=download(asset['browser_download_url'],60*1024*1024)
    if hashlib.sha256(blob).hexdigest()!=digest:
        raise UpdateError("Coolify CLI asset digest does not match GitHub release metadata")
    payload=extract_binary(blob)
    # Stage in the same directory for atomic replacement. Never extract arbitrary tar contents.
    fd,temp=tempfile.mkstemp(prefix='.coolify-cli-',dir=dest.parent)
    stage=Path(temp)
    try:
        with os.fdopen(fd,'wb') as out:
            out.write(payload)
        stage.chmod(0o755)
        sm=run([str(stage),'version'],timeout=12)
        if sm.code:
            raise UpdateError("Downloaded Coolify CLI could not start; existing binary preserved")
        previous=dest.with_name('coolify.cooler-previous')
        if dest.exists():
            if previous.is_symlink() or previous.is_dir():
                raise UpdateError("Unexpected backup destination")
            # Keep previous executable. The official CLI may have been installed by an upstream mechanism.
            import shutil
            shutil.copy2(dest,previous)
            previous.chmod(0o700)
        os.replace(stage,dest)
    finally:
        stage.unlink(missing_ok=True)
    return f"Official Coolify CLI {tag} installed at {dest}; no contexts or tokens were modified"
