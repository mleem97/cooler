# SPDX-License-Identifier: Apache-2.0
"""One-shot Forgejo autoscaler for systemd timers. GitHub ARC scales itself.

Uses a process lock, validates EVERY credential before mutating anything,
then launches repo-scoped ephemeral Kubernetes Jobs. Never touches host Docker.
"""
from __future__ import annotations

import fcntl
import json
from pathlib import Path
import os
import re
import subprocess
import tempfile
from .runners import RunnerSet, load_policy
from .forgejo_runners import token_file_read, reconcile

LOCK = Path('/var/lib/cooler/runner-reconcile.lock')
SYSTEMD_SERVICE=Path('/etc/systemd/system/cooler-runner-reconcile.service')
SYSTEMD_TIMER=Path('/etc/systemd/system/cooler-runner-reconcile.timer')


def run_once(pools:list[RunnerSet], *, approved:bool, lock_path:Path=LOCK, reconcile_fn=reconcile) -> list[str]:
    if not approved:
        raise PermissionError('Autoscaling requires explicit approval')
    forgejo=[p for p in pools if p.provider=='forgejo']
    if not forgejo:
        return ['No Forgejo pools configured; GitHub ARC scales independently']
    # Preflight secrets and trust boundaries BEFORE creating jobs.
    auth={}
    for pool in forgejo:
        if not pool.token_file:
            raise ValueError(f'Forgejo instance {pool.instance} lacks a scoped token_file')
        auth[pool.instance]=token_file_read(Path(pool.token_file))
    lock_path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if lock_path.is_symlink():
        raise PermissionError('Runner lock cannot be a symbolic link')
    fd=os.open(lock_path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Another runner reconciliation is already in progress')
        output=[]
        # Each pool is quota-capped and namespaces have independent hard limits.
        for pool in forgejo:
            result=reconcile_fn(pool,auth[pool.instance],approved=True)
            output.extend(result or [f'{pool.instance}/{pool.repo}/{pool.job_class}: no changes'])
        return output
    finally:
        os.close(fd)


def _context(value:str):
    if not re.fullmatch(r'[A-Za-z0-9._:@-]{1,120}',value):
        raise ValueError('Unsafe kubectl context name')
    return value


def timer_files(kube_context:str) -> tuple[str,str]:
    context=_context(kube_context)
    service=f'''[Unit]
Description=Cooler Forgejo ephemeral runner reconciliation
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=root
UMask=0077
Environment=KUBECONFIG=/etc/cooler/kubeconfig
ExecStart=/usr/local/bin/cooler runners autoscale --once --kube-context={context} --yes --experimental
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/cooler
TimeoutStartSec=180
'''
    timer='''[Unit]
Description=Cooler Forgejo CI runner autoscaler (one-shot every minute)

[Timer]
OnBootSec=2min
OnUnitInactiveSec=1min
RandomizedDelaySec=4s
AccuracySec=5s
Unit=cooler-runner-reconcile.service

[Install]
WantedBy=timers.target
'''
    return service,timer


def install_timer(kube_context:str, *, approved:bool, run=subprocess.run) -> str:
    if not approved:
        raise PermissionError('Installing a system timer requires --yes')
    if os.geteuid()!=0:
        raise PermissionError('System timer installation requires root')
    if not Path('/usr/local/bin/cooler').is_file():
        raise RuntimeError('System-installed cooler required')
    kube=Path('/etc/cooler/kubeconfig')
    if kube.is_symlink() or not kube.is_file() or kube.stat().st_mode & 0o077:
        raise PermissionError('Dedicated root-only /etc/cooler/kubeconfig required')
    for item in (SYSTEMD_SERVICE,SYSTEMD_TIMER):
        if item.exists() or item.is_symlink():
            raise RuntimeError(f'Refusing to overwrite existing unit {item}')
    service,timer=timer_files(kube_context)
    for path,contents in ((SYSTEMD_SERVICE,service),(SYSTEMD_TIMER,timer)):
        path.write_text(contents)
        path.chmod(0o644)
    for argv in (['systemctl','daemon-reload'],['systemctl','enable','--now',SYSTEMD_TIMER.name]):
        result=run(argv,capture_output=True,text=True,timeout=30)
        if result.returncode:
            raise RuntimeError('Systemd timer configuration failed; inspect units before retrying')
    return 'Enabled protected one-minute Forgejo autoscale timer'
