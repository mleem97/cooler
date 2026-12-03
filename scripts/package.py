#!/usr/bin/env python3
"""Build deterministic-ish stable release tar.gz and SHA256SUMS from the source."""
from __future__ import annotations
import argparse, hashlib, io, os, tarfile, gzip
from pathlib import Path

FILES = ('.dockerignore', '.gitignore', '.editorconfig', '.gitattributes', '.pre-commit-config.yaml', 'VERSION', 'launcher.py', 'install.sh', 'uninstall.sh', 'LICENSE', 'NOTICE', 'README.md', 'AGENTS.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'SECURITY.md', 'SUPPORT.md', 'GOVERNANCE.md', 'CHANGELOG.md', 'THIRD_PARTY_NOTICES.md', 'pyproject.toml')
FOLDERS = ('cooler', 'legacy', 'systemd', 'docs', 'tests', 'scripts', 'examples', 'deploy', 'native', 'bin', '.github', '.forgejo')


def package(source: Path, dest: Path):
    v = (source / 'VERSION').read_text().strip()
    name = f'cooler-v{v}'
    dest.mkdir(parents=True, exist_ok=True)
    files = [source / f for f in FILES]
    for folder in FOLDERS:
        files.extend(p for p in (source/folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts and not p.name.endswith('.pyc'))
    files = sorted(files, key=lambda p: p.relative_to(source).as_posix())
    with io.BytesIO() as raw:
        with tarfile.open(fileobj=raw, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for path in files:
                if path.is_symlink(): raise RuntimeError(f'Symlink not distributable: {path}')
                item = tar.gettarinfo(str(path), arcname=f'{name}/{path.relative_to(source).as_posix()}')
                item.uid = item.gid = 0
                item.uname = item.gname = ''
                item.mtime = 0
                item.mode = 0o755 if path.name in ('install.sh','uninstall.sh','launcher.py') or path.suffix=='.sh' else 0o644
                with path.open('rb') as f: tar.addfile(item, fileobj=f)
        content = raw.getvalue()
    archive = dest / (name + '.tar.gz')
    with archive.open('wb') as f:
        with gzip.GzipFile(filename='', mode='wb', fileobj=f, mtime=0, compresslevel=9) as z: z.write(content)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    try:
        from scripts.sbom import emit
    except ModuleNotFoundError:
        from sbom import emit
    sbom=emit(source,dest)
    sbom_digest=hashlib.sha256(sbom.read_bytes()).hexdigest()
    (dest/'SHA256SUMS').write_text(f'{digest}  {archive.name}\n{sbom_digest}  {sbom.name}\n')
    print(str(archive))
    return archive

if __name__ == '__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('--dest',default='dist'); opts=ap.parse_args()
    package(Path(__file__).resolve().parents[1], Path(opts.dest).resolve())
