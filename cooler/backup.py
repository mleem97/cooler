# SPDX-License-Identifier: Apache-2.0
"""Safer Restic orchestration. Restores go only to a new empty directory.

This wrapper does not replace transactionally consistent database dumps.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess

CONFIG = Path('/etc/cooler/backup.json')
SAFE_REPO = re.compile(r'^((s3:https://|sftp:|rest:https://|/)[^\s\x00-\x1f]+)$')


def load(path: Path=CONFIG) -> dict:
    path=Path(path)
    if path.is_symlink():
        raise PermissionError('Backup configuration may not be a symlink')
    info=path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise PermissionError('Backup config requires restrictive permissions (0600)')
    obj=json.loads(path.read_text())
    if not isinstance(obj,dict) or obj.get('schema')!=1:
        raise ValueError('Backup config must use schema 1')
    repository=obj.get('repository');password_file=obj.get('password_file')
    if not isinstance(repository,str) or not SAFE_REPO.fullmatch(repository):
        raise ValueError('Unsupported/unsafe Restic repository URI')
    if not isinstance(password_file,str) or not Path(password_file).is_absolute():
        raise ValueError('Require absolute Restic password_file')
    pw=Path(password_file)
    if pw.is_symlink() or not pw.is_file() or pw.stat().st_mode & 0o077:
        raise PermissionError('Restic password_file must be regular and mode 0600')
    paths=obj.get('paths')
    if not isinstance(paths,list) or not paths:
        raise ValueError('Specify at least one path to back up')
    forbidden=('/dev','/proc','/sys','/run','/var/run','/var/lib/docker/overlay2')
    for value in paths:
        if not isinstance(value,str) or not value.startswith('/') or value=='/' or '..' in Path(value).parts:
            raise ValueError('Backup path must be a narrow absolute path')
        if any(value==bad or value.startswith(bad+'/') for bad in forbidden):
            raise ValueError('Unsafe backup path')
    excludes=obj.get('excludes',[])
    if not isinstance(excludes,list) or any(not isinstance(x,str) or len(x)>256 for x in excludes):
        raise ValueError('Invalid excludes')
    # Backend-specific credentials can be supplied from a root-owned environment
    # file loaded externally by the service, never in the JSON file.
    return obj


def _call(arguments: list[str], config:dict, *, runner=subprocess.run):
    env=os.environ.copy()
    env['RESTIC_REPOSITORY']=config['repository']
    env['RESTIC_PASSWORD_FILE']=config['password_file']
    env['RESTIC_CACHE_DIR']=str(config.get('cache_dir','/var/cache/cooler/restic'))
    output=runner(['restic','--no-lock']+arguments if arguments[:1]==['snapshots'] else ['restic']+arguments,
                  env=env,capture_output=True,text=True,timeout=3600)
    if output.returncode:
        raise RuntimeError(f'Restic operation failed with code {output.returncode}; inspect host logs (secrets never printed)')
    return output.stdout.strip()


def execute(args):
    conf=load(args.config)
    if args.backup_cmd=='plan':
        safe={k:v for k,v in conf.items() if k not in ('password_file',)}
        safe['password_file']='[configured]'
        return json.dumps(safe,indent=2)
    if args.backup_cmd in ('init','run','check','restore') and not args.yes:
        raise PermissionError('Explicit --yes required for remote backup/recovery action')
    if args.backup_cmd=='init':
        return _call(['init'],conf) or 'Repository initialized'
    if args.backup_cmd=='check':
        return _call(['check'],conf) or 'Repository integrity checked'
    if args.backup_cmd=='snapshots':
        return _call(['snapshots','--json'],conf)
    if args.backup_cmd=='run':
        excludes=[f'--exclude={x}' for x in conf.get('excludes',[])]
        return _call(['backup','--one-file-system','--tag','cooler',*excludes,'--',*conf['paths']],conf) or 'Backup created'
    if args.backup_cmd=='restore':
        target=Path(args.target)
        if target.is_symlink() or not target.is_dir() or any(target.iterdir()):
            raise ValueError('Restore target must already exist, be empty, and not be a symlink')
        if str(target) in ('/','/etc','/data','/var'):
            raise ValueError('Refusing to overwrite production directories')
        if not re.fullmatch(r'[0-9a-f]{8,64}|latest',args.snapshot):
            raise ValueError('Invalid snapshot identifier')
        return _call(['restore',args.snapshot,'--target',str(target)],conf) or 'Snapshot restored into isolated target'
    raise ValueError('Unknown backup command')


def register(sub):
    p=sub.add_parser('backup',help='Restic backups and isolated restore checks')
    p.add_argument('--config',type=Path,default=CONFIG)
    sp=p.add_subparsers(dest='backup_cmd',required=True)
    for action in ('plan','snapshots','init','run','check','restore'):
        x=sp.add_parser(action)
        if action in ('init','run','check','restore'):
            x.add_argument('--yes',action='store_true')
        if action=='restore':
            x.add_argument('--snapshot',default='latest')
            x.add_argument('--target',required=True)
    return p
