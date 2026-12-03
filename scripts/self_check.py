#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Portable pre-flight: security invariants, syntax, unit/integration mocks, packaging.

Does not touch a running Docker daemon, systemd or network. Additional
SAST/dependency scanners run in CI and may be installed by developers.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MANDATORY = (
    'LICENSE','NOTICE','README.md','AGENTS.md','CONTRIBUTING.md','CODE_OF_CONDUCT.md',
    'SECURITY.md','SUPPORT.md','CHANGELOG.md','GOVERNANCE.md',
    '.github/workflows/ci.yml','.github/workflows/security.yml',
    '.github/workflows/release.yml','.github/copilot-instructions.md',
    '.forgejo/workflows/ci.yml','.forgejo/workflows/release-build.yml',
    'docs/SERVER_SHARING.md','docs/THREAT_MODEL.md','docs/TESTING.md',
    'docs/RUNNERS.md','docs/HOST_SECURITY.md','docs/RESTIC_BACKUPS.md',
    'docs/OBSERVABILITY.md','docs/VM_PROVISIONING.md','docs/ACTIONSRUNNER.md',
    'deploy/coolify-actionsrunner/compose.yaml','deploy/coolify-actionsrunner/Dockerfile',
    'scripts/publish-github-pr.sh','scripts/bootstrap.sh','scripts/promotion.py',
    'docs/PROMOTION.md','docs/SETUP_WIZARD.md','.github/workflows/promotion.yml',
    'examples/runners.json','examples/backup.json','examples/observability.json',
    'examples/setup.json', 'docs/NIGHTLY_HARDENING.md', 'cooler/nightly.py',
    'docs/NATIVE_TUI.md', 'cooler/stack.py',
    'native/go.mod', 'native/go.sum', 'native/cmd/cooler-tui/main.go',
    'native/internal/app/model.go', 'native/internal/bridge/bridge.go',
    'scripts/verified_bootstrap.py',
)


def run(cmd: list[str], name: str) -> None:
    print(f'[check] {name}', flush=True)
    p = subprocess.run(cmd, cwd=ROOT, timeout=160)
    if p.returncode:
        raise RuntimeError(f'{name} failed (exit={p.returncode})')


def check_static() -> None:
    missing = [x for x in MANDATORY if not (ROOT/x).is_file()]
    if missing:
        raise RuntimeError('Missing public repository files: '+', '.join(missing))
    text=(ROOT/'LICENSE').read_text(encoding='utf-8')
    if 'Apache License' not in text[:90] or 'Version 2.0' not in text[:150]:
        raise RuntimeError('Canonical Apache-2.0 license missing')
    version=(ROOT/'VERSION').read_text().strip()
    if (ROOT/'cooler/__init__.py').read_text().count(f'__version__ = "{version}"') != 1:
        raise RuntimeError('VERSION/__version__ mismatch')
    project=(ROOT/'pyproject.toml').read_text(encoding='utf-8')
    if f'version = "{version}"' not in project or 'Apache-2.0' not in project:
        raise RuntimeError('pyproject/version/license mismatch')
    for workflow in list((ROOT/'.github/workflows').glob('*.yml')) + list((ROOT/'.forgejo/workflows').glob('*.yml')):
        code=workflow.read_text(encoding='utf-8')
        if 'pull_request_target:' in code or 'curl | bash' in code or 'write-all' in code:
            raise RuntimeError(f'Unsafe CI pattern in {workflow}')
    for source in [*ROOT.joinpath('cooler').rglob('*.py'), *ROOT.joinpath('scripts').glob('*.py'), ROOT/'launcher.py']:
        ast.parse(source.read_text(encoding='utf-8'), filename=str(source))
    for name in ('install.sh','uninstall.sh'):
        code=(ROOT/name).read_text()
        if not code.startswith('#!/usr/bin/env bash'):
            raise RuntimeError(f'Unexpected shell interpreter: {name}')
    for path in ROOT.rglob('*'):
        if any(s in path.parts for s in ('.git','.venv','__pycache__','dist')):
            continue
        if path.is_symlink():
            raise RuntimeError(f'Symbolic link in source tree: {path}')
        if path.is_file() and (path.name.startswith('id_rsa') or path.suffix in ('.pem','.key','.p12')):
            raise RuntimeError(f'Possible embedded credential: {path}')
    # Example JSON must parse and runner quota policy must validate.
    import json
    sys.path.insert(0,str(ROOT))
    from cooler.runners import load_policy
    for example in ('runners','backup','observability','setup'):
        json.loads((ROOT/'examples'/f'{example}.json').read_text())
    load_policy(ROOT/'examples/runners.json')
    from cooler.setup import read_config
    read_config(ROOT/'examples/setup.json')
    print('[check] repository metadata and safety policy: OK',flush=True)


def main():
    p=argparse.ArgumentParser(description='Offline security and quality self-checks')
    p.add_argument('--no-tests',action='store_true',help='Only metadata and syntax')
    p.add_argument('--no-packaging',action='store_true',help='Skip archive integrity test')
    args=p.parse_args()
    check_static()
    for shell in ('install.sh','uninstall.sh','legacy/setup-coolify-proxy.sh','legacy/install-observability.sh','scripts/publish-github-pr.sh','scripts/bootstrap.sh'):
        run(['bash','-n',shell],f'bash syntax: {shell}')
    if not args.no_tests:
        run([sys.executable,'-m','unittest','discover','-s','tests','-v'],'unit regression tests')
    if not args.no_packaging:
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)
            run([sys.executable,'scripts/package.py','--dest',td],'release packaging')
            version=(ROOT/'VERSION').read_text().strip()
            archive=out/f'cooler-v{version}.tar.gz'
            expect=(out/'SHA256SUMS').read_text().split()[0]
            actual=hashlib.sha256(archive.read_bytes()).hexdigest()
            if expect != actual:
                raise RuntimeError('Release archive SHA256 mismatch')
        print('[check] deterministic archive checksum: OK',flush=True)
    print('Cooler self-check: PASS',flush=True)

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError,SyntaxError,subprocess.TimeoutExpired) as err:
        print(f'Cooler self-check: FAIL: {err}',file=sys.stderr)
        sys.exit(1)
