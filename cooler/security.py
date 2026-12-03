# SPDX-License-Identifier: Apache-2.0
"""Conservative, reversible Linux baseline. Never modifies SSH or firewalls."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from .audit import host_audit

# Safe, well-defined kernel hardening subset. Do not touch rp_filter,
# br_netfilter, ip_forward or unprivileged user namespaces for Coolify/Incus/PVE.
KERNEL = {
    'fs.protected_hardlinks': '1',
    'fs.protected_symlinks': '1',
    'kernel.dmesg_restrict': '1',
    'kernel.kptr_restrict': '2',
    'net.ipv4.conf.all.accept_redirects': '0',
    'net.ipv4.conf.default.accept_redirects': '0',
    'net.ipv6.conf.all.accept_redirects': '0',
    'net.ipv6.conf.default.accept_redirects': '0',
}
SYSCTL = Path('/etc/sysctl.d/98-cooler-security.conf')
STATE = Path('/var/lib/cooler/security-state.json')


def _get(name: str) -> str | None:
    p=Path('/proc/sys') / name.replace('.','/')
    try:
        return p.read_text().strip()
    except (OSError, PermissionError):
        return None


def inspect_kernel() -> list[dict]:
    return [{'id':k,'actual':_get(k),'target':v,'result':('unknown' if _get(k) is None else 'pass' if _get(k)==v else 'warn')} for k,v in KERNEL.items()]


def plan() -> dict:
    checks=inspect_kernel()
    return {'controls':checks, 'pending':[x for x in checks if x['result']!='pass'],
            'unmanaged_changes':['SSH','firewall','Docker daemon','kernel modules','mount options','unprivileged user namespaces'],
            'standards':['CIS Linux Benchmark (partial)','CIS Controls v8.1 (partial)','OWASP ASVS: application testing separately']}


def _file_safe(path:Path, *, should_exist=False):
    if path.is_symlink():
        raise PermissionError(f'Symbolic link forbidden: {path}')
    if should_exist and not path.is_file():
        raise PermissionError(f'Required file missing: {path}')
    if path.exists():
        st=path.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022:
            raise PermissionError(f'Unsafe owned configuration file: {path}')


def _atomic(path:Path, data:str, mode:int=0o600):
    fd,tmp=tempfile.mkstemp(prefix='.cooler-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp,mode)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _apply_values(mapping:dict, runner=subprocess.run):
    # Dynamic writes only to the allowlisted kernel keys above.
    for key,value in mapping.items():
        if key not in KERNEL or not re.fullmatch(r'\d+',value):
            raise ValueError('Unapproved kernel setting')
    for key,value in mapping.items():
        p=runner(['sysctl','-w',f'{key}={value}'],capture_output=True,text=True,timeout=12)
        if p.returncode:
            raise RuntimeError(f'Unable to set safe kernel control {key}')


def apply(*,approved:bool,root:Path|None=None,runner=subprocess.run) -> str:
    """Apply reversible subset; stop before mutation if existing file is unmanaged."""
    if not approved:
        raise PermissionError('Explicit --yes required')
    if os.geteuid()!=0:
        raise PermissionError('Host hardening requires root')
    file=SYSCTL if root is None else root/'etc/sysctl.d/98-cooler-security.conf'
    state=STATE if root is None else root/'var/lib/cooler/security-state.json'
    file.parent.mkdir(parents=True,exist_ok=True)
    state.parent.mkdir(parents=True,exist_ok=True)
    if state.exists() or state.is_symlink():
        raise RuntimeError('Baseline already applied; inspect or rollback before another apply')
    _file_safe(file)
    _file_safe(state)
    before={key:_get(key) for key in KERNEL}
    if any(v is None for v in before.values()):
        raise RuntimeError('One or more kernel keys unavailable; no changes made')
    original=file.read_text() if file.exists() else None
    _atomic(state,json.dumps({'schema':1,'original_file':original,'previous_values':before},indent=2))
    desired='\n'.join(['# Cooler safe kernel baseline; managed by cooler security','']+[f'{k} = {v}' for k,v in KERNEL.items()])+'\n'
    try:
        _atomic(file,desired,0o644)
        _apply_values(KERNEL,runner=runner)
    except Exception:
        # Attempt immediate rollback for partial application.
        try:
            _apply_values(before,runner=runner)
            if original is None:
                file.unlink(missing_ok=True)
            else:
                _atomic(file,original,0o644)
            state.unlink(missing_ok=True)
        except Exception:
            raise RuntimeError('Hardening failed and automatic rollback was incomplete; inspect security-state.json')
        raise
    return f'Applied {len(KERNEL)} reversible sysctl controls; SSH, firewall and Docker unchanged'


def rollback(*,approved:bool,root:Path|None=None,runner=subprocess.run) -> str:
    if not approved:
        raise PermissionError('Explicit --yes required')
    if os.geteuid()!=0:
        raise PermissionError('Rollback requires root')
    file=SYSCTL if root is None else root/'etc/sysctl.d/98-cooler-security.conf'
    state=STATE if root is None else root/'var/lib/cooler/security-state.json'
    _file_safe(file);_file_safe(state,should_exist=True)
    data=json.loads(state.read_text())
    if data.get('schema')!=1 or set(data.get('previous_values',{}))!=set(KERNEL):
        raise RuntimeError('Saved security state is malformed')
    original=data['original_file']
    if original is None:
        file.unlink(missing_ok=True)
    else:
        if not isinstance(original,str):raise ValueError('Invalid baseline backup')
        _atomic(file,original,0o644)
    _apply_values(data['previous_values'],runner=runner)
    state.unlink()
    return 'Previous kernel values and configuration restored'


def register(sub):
    p=sub.add_parser('security',help='Audit and explicitly apply a small reversible host baseline')
    sp=p.add_subparsers(dest='security_cmd',required=True)
    sp.add_parser('plan')
    sp.add_parser('audit')
    apply_cmd=sp.add_parser('apply');apply_cmd.add_argument('--yes',action='store_true')
    rollback_cmd=sp.add_parser('rollback');rollback_cmd.add_argument('--yes',action='store_true')
    return p


def execute(args):
    if args.security_cmd=='audit':
        from .audit import format_findings
        return format_findings(host_audit())+'\nKernel controls:\n'+json.dumps(inspect_kernel(),indent=2)
    if args.security_cmd=='plan':
        return json.dumps(plan(),indent=2)
    if args.security_cmd=='apply':
        return apply(approved=args.yes)
    if args.security_cmd=='rollback':
        return rollback(approved=args.yes)
    raise ValueError('Unknown security command')
