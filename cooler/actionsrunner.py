# SPDX-License-Identifier: Apache-2.0
"""Manage the isolated coolify-actionsrunner controller and its heartbeat.

GitHub ARC runs in Kubernetes and remains under its official controller.
This service reconciles Forgejo ephemeral pools with the existing quota policy.
It does not run arbitrary workflow code on the Coolify host or expose an API.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import sys
import subprocess
import tempfile
import time

from .runners import DEFAULT_POLICY, load_policy

SERVICE = 'coolify-actionsrunner'
CONTAINER = 'coolify-actionsrunner'
COMPOSE = Path(__file__).resolve().parents[1] / 'deploy' / SERVICE / 'compose.yaml'
STATE = Path('/var/lib/cooler/actionsrunner-health.json')
STATE_DIR = Path('/var/lib/cooler/actionsrunner')
DEFAULT_INTERVAL = 60


def _check_file(path: Path, *, private: bool = True) -> None:
    if path.is_symlink():
        raise PermissionError(f'Symbolic links not permitted: {path}')
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise PermissionError(f'Not a regular file: {path}')
    if private and info.st_mode & 0o077:
        raise PermissionError(f'Credentials must be owner-only (0600): {path}')
    if private and info.st_uid not in (0, os.geteuid()):
        raise PermissionError(f'Credentials have unexpected owner: {path}')


def preflight(policy: Path, kubeconfig: Path) -> dict:
    """No host changes. Require prepared credential files before installing."""
    _check_file(Path(policy), private=False)
    _check_file(Path(kubeconfig))
    pools, cfg = load_policy(Path(policy))
    forgejo = [p for p in pools if p.provider == 'forgejo']
    secrets_dir = Path(policy).parent / 'secrets'
    if forgejo and (secrets_dir.is_symlink() or not secrets_dir.is_dir()):
        raise PermissionError('Missing private secrets directory alongside runner policy')
    if forgejo and (secrets_dir.stat().st_mode & 0o077):
        raise PermissionError('Secret directory must be owner-only (0700)')
    for pool in forgejo:
        if not pool.token_file:
            raise ValueError(f'Forgejo pool {pool.instance} lacks a token_file')
        token_path=Path(pool.token_file)
        if token_path.parent != secrets_dir:
            raise PermissionError('Forgejo token_file must reside beside the policy in its private secrets/ directory')
        _check_file(token_path)
    return {
        'service': SERVICE,
        'compose': str(COMPOSE),
        'instances': len(cfg['instances']),
        'github_arc_pools': sum(p.provider == 'github' for p in pools),
        'forgejo_pools': len(forgejo),
        'mode': 'GitHub ARC external + Forgejo Kubernetes ephemeral controller',
        'credentials': 'validated paths; values never printed',
    }


def _exec(argv: list[str], *, timeout: int = 120, env: dict | None = None):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)


def _docker_check() -> None:
    if not shutil.which('docker'):
        raise RuntimeError('Docker CLI is required')
    result = _exec(['docker', 'compose', 'version'], timeout=20)
    if result.returncode:
        raise RuntimeError('Docker Compose V2 is required')


def _compose(action: str, *, policy: Path = DEFAULT_POLICY, kubeconfig: Path = Path('/etc/cooler/kubeconfig'),
             context: str | None = None, interval: int = DEFAULT_INTERVAL):
    if not COMPOSE.is_file():
        raise RuntimeError(f'Missing bundled Compose file: {COMPOSE}')
    environment = dict(os.environ)
    credential_path = Path(policy).absolute()
    kube_path = Path(kubeconfig).absolute()
    environment.update({
        'COOLER_ACTIONSRUNNER_POLICY_FILE': str(credential_path),
        'COOLER_ACTIONSRUNNER_SECRETS_DIR': str(credential_path.parent / 'secrets'),
        'COOLER_ACTIONSRUNNER_KUBECONFIG': str(kube_path),
        'COOLER_ACTIONSRUNNER_STATE_DIR': '/var/lib/cooler/actionsrunner',
        'COOLER_ACTIONSRUNNER_KUBE_CONTEXT': context or '',
        'COOLER_ACTIONSRUNNER_INTERVAL': str(interval),
    })
    if action == 'install':
        cmd = ['docker', 'compose', '-f', str(COMPOSE), '-p', SERVICE, 'up', '--build', '-d', '--wait', '--wait-timeout', '180']
    elif action == 'remove':
        cmd = ['docker', 'compose', '-f', str(COMPOSE), '-p', SERVICE, 'down', '--remove-orphans']
    else:
        raise ValueError('Unsupported compose action')
    result = _exec(cmd, timeout=600, env=environment)
    if result.returncode:
        raise RuntimeError(f'{SERVICE} {action} failed; review Docker Compose logs (exit {result.returncode})')
    return f'{SERVICE}: {action} completed'


def install(*, policy: Path, kubeconfig: Path, context: str,
            interval: int = DEFAULT_INTERVAL, approved: bool = False, experimental: bool = False) -> str:
    if not (approved and experimental):
        raise PermissionError('Installation requires --yes --experimental')
    if os.geteuid() != 0:
        raise PermissionError('Container installation requires root')
    if not context or len(context) > 120 or not all(c.isalnum() or c in '-._:@' for c in context):
        raise ValueError('An explicit safe Kubernetes context is required')
    if not 30 <= interval <= 3600:
        raise ValueError('Interval must be 30..3600 seconds')
    preflight(policy, kubeconfig)
    _docker_check()
    # Do not silently use the host's default Kubernetes context.
    if shutil.which('kubectl'):
        env = dict(os.environ, KUBECONFIG=str(kubeconfig))
        active = _exec(['kubectl','config','current-context'],timeout=20,env=env)
        if active.returncode or active.stdout.strip() != context:
            raise PermissionError('Kubernetes context mismatch; refusing deployment')
    state_dir = STATE_DIR
    if state_dir.is_symlink():
        raise PermissionError('Controller state may not be a symlink')
    state_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
    state_dir.chmod(0o700)
    return _compose('install', policy=policy, kubeconfig=kubeconfig, context=context, interval=interval)


def remove(*, approved: bool) -> str:
    if not approved:
        raise PermissionError('Remove requires --yes')
    if os.geteuid() != 0:
        raise PermissionError('Removing controller requires root')
    if not shutil.which('docker'):
        raise RuntimeError('Docker CLI is required')
    # Preserve all credentials and kubeconfig; no deletion of state or data.
    return _compose('remove', policy=Path('/etc/cooler/runners.json'), kubeconfig=Path('/etc/cooler/kubeconfig'), context='unused')


def _heartbeat(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
    if path.is_symlink() or path.parent.is_symlink():
        raise PermissionError('Heartbeat path cannot be a symlink')
    fd, tmp = tempfile.mkstemp(prefix='.actionsrunner-',dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(payload,stream)
            stream.write('\n')
        os.chmod(tmp,0o600)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def health(path: Path = STATE, *, max_age: int = 300, now: float | None = None) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        tick = float(data['updated'])
        return 0 <= (time.time() if now is None else now) - tick <= max_age and data.get('status') in ('ok','idle')
    except (OSError,ValueError,TypeError,KeyError):
        return False


def run_loop(*, policy: Path, kubeconfig: Path, context: str,
             interval: int, state: Path = STATE,
             run_once_fn=None, sleeper=time.sleep, once: bool = False) -> int:
    if not 30 <= interval <= 3600:
        raise ValueError('Interval must be 30..3600 seconds')
    report=preflight(policy,kubeconfig)
    env=os.environ
    env['KUBECONFIG']=str(kubeconfig)
    active = _exec(['kubectl','config','current-context'],timeout=20,env=dict(env))
    if active.returncode or active.stdout.strip() != context:
        raise PermissionError('Kubernetes context mismatch; refusing reconciliation')
    from .autoscale import run_once
    reconcile_func = run_once if run_once_fn is None else run_once_fn
    pools,_=load_policy(policy)
    stopped=False
    def stop(_signal,_frame):
        nonlocal stopped
        stopped=True
    if not once:
        signal.signal(signal.SIGTERM,stop)
        signal.signal(signal.SIGINT,stop)
    while not stopped:
        try:
            output=reconcile_func(pools,approved=True,lock_path=Path('/var/lib/cooler/runner-reconcile.lock'))
            _heartbeat(state,{'updated':time.time(),'status':'ok' if report['forgejo_pools'] else 'idle',
                              'github_arc_pools':report['github_arc_pools'],
                              'forgejo_pools':report['forgejo_pools'],
                              'message':'reconciled' if output else 'no work'})
            print(f'{SERVICE}: reconciliation completed ({report["forgejo_pools"]} Forgejo pools)',flush=True)
            if once: return 0
        except Exception as exc:
            print(f'{SERVICE}: reconciliation failed ({type(exc).__name__}); no fallback to global runner', file=sys.stderr, flush=True)
            _heartbeat(state,{'updated':time.time(),'status':'degraded',
                              'error_type':type(exc).__name__})
            if once: raise
        if not once: sleeper(interval)
    return 0


def register(sub):
    p=sub.add_parser('actionsrunner',help='Manage coolify-actionsrunner controller container')
    actions=p.add_subparsers(dest='ar_action',required=True)
    for name in ('plan','install','run'):
        a=actions.add_parser(name)
        a.add_argument('--policy',type=Path,default=DEFAULT_POLICY)
        a.add_argument('--kubeconfig',type=Path,default=Path('/etc/cooler/kubeconfig'))
        a.add_argument('--kube-context',required=name!='plan')
        a.add_argument('--interval',type=int,default=DEFAULT_INTERVAL)
        if name != 'plan':
            a.add_argument('--yes',action='store_true')
            a.add_argument('--experimental',action='store_true')
    for name in ('status','logs','start','stop','restart','remove'):
        a=actions.add_parser(name)
        if name in ('start','stop','restart','remove'):
            a.add_argument('--yes',action='store_true')
    return p


def execute(args):
    action=args.ar_action
    if action=='plan':
        return json.dumps(preflight(args.policy,args.kubeconfig),indent=2)
    if action=='install':
        return install(policy=args.policy,kubeconfig=args.kubeconfig,context=args.kube_context,
                       interval=args.interval,approved=args.yes,experimental=args.experimental)
    if action=='run':
        if not (args.yes and args.experimental):
            raise PermissionError('Runner daemon requires --yes --experimental')
        return run_loop(policy=args.policy,kubeconfig=args.kubeconfig,context=args.kube_context,interval=args.interval)
    if action=='remove':
        return remove(approved=args.yes)
    from .services import status,logs,operate
    if action=='status':
        s=status(CONTAINER)
        return f'{s.name}: {s.state}, health={s.health}'
    if action=='logs':
        return logs(CONTAINER)
    if action in ('start','stop','restart'):
        if not args.yes:
            raise PermissionError('Service mutation requires --yes')
        return operate(CONTAINER,action)
    raise ValueError('Unknown actionsrunner action')


def main(argv=None):
    p=argparse.ArgumentParser(prog='cooler.actionsrunner')
    sp=p.add_subparsers(dest='command',required=True)
    h=sp.add_parser('health')
    h.add_argument('--path',type=Path,default=STATE)
    h.add_argument('--max-age',type=int,default=300)
    a=p.parse_args(argv)
    if a.command=='health':
        return 0 if health(a.path,max_age=a.max_age) else 1
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
