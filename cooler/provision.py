# SPDX-License-Identifier: Apache-2.0
"""Local-only creation of isolated VMs via Incus or Proxmox CLI.

No network/SSH/Docker rewrites. All actions explicit; no existing VM modified.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import subprocess

NAME=re.compile(r'^[a-z][a-z0-9-]{0,40}[a-z0-9]$')
IMAGE=re.compile(r'^[a-z0-9][a-z0-9_.:/@-]{0,190}$')

@dataclass(frozen=True)
class VMPlan:
    backend: str
    vm_id: str
    cpus: int
    ram_mib: int
    disk_gib: int
    image: str
    profile: str
    command_sequence: tuple[tuple[str,...],...]


def plan_vm(backend:str, vm_id:str, cpus:int, ram_mib:int, disk_gib:int,
            image:str,profile:str='default') -> VMPlan:
    if backend not in ('incus','proxmox'):
        raise ValueError('Only VM backends incus/proxmox supported')
    if type(cpus)!=int or not 1<=cpus<=128 or type(ram_mib)!=int or not 512<=ram_mib<=524288 or type(disk_gib)!=int or not 8<=disk_gib<=4096:
        raise ValueError('VM CPU/RAM/disk outside permitted quotas')
    if not IMAGE.fullmatch(image) or not NAME.fullmatch(profile):
        raise ValueError('Invalid template/image/profile')
    if backend=='incus':
        if not NAME.fullmatch(vm_id):
            raise ValueError('Invalid Incus VM name')
        commands=(('incus','launch',image,vm_id,'--vm','--profile',profile,
                   '--config',f'limits.cpu={cpus}','--config',f'limits.memory={ram_mib}MiB',
                   '--device','root,size='+str(disk_gib)+'GiB'),)
    else:
        if not vm_id.isdecimal() or not 100<=int(vm_id)<=999999999:
            raise ValueError('Proxmox VMID must be numeric >=100')
        if not image.isdecimal() or int(image)==int(vm_id):
            raise ValueError('Proxmox template VMID required and must differ from target')
        commands=(('qm','clone',image,vm_id,'--full','1'),
                  ('qm','set',vm_id,'--cores',str(cpus),'--memory',str(ram_mib)),
                  ('qm','start',vm_id))
        # Proxmox disk sizes inherit from an approved template. Growing the disk
        # requires storage-specific identification and separate confirmation.
    return VMPlan(backend,vm_id,cpus,ram_mib,disk_gib,image,profile,commands)


def execute_vm(plan:VMPlan, *, approved:bool, run=subprocess.run) -> str:
    if not approved:
        raise PermissionError('VM provisioning requires --yes')
    import os
    if os.geteuid()!=0:
        raise PermissionError('VM provisioning requires root on the target hypervisor')
    import shutil
    if not shutil.which('incus' if plan.backend=='incus' else 'qm'):
        raise RuntimeError('VM hypervisor CLI not present on this host')
    probe=['incus','info',plan.vm_id] if plan.backend=='incus' else ['qm','status',plan.vm_id]
    result=run(probe, capture_output=True,text=True,timeout=20)
    if result.returncode==0:
        raise RuntimeError('VM already exists; refusing to alter it')
    completed=[]
    for cmd in plan.command_sequence:
        p=run(list(cmd),capture_output=True,text=True,timeout=600)
        if p.returncode:
            raise RuntimeError('VM provisioning halted after operations: '+str(completed)+'; inspect hypervisor before retry (no destructive rollback)')
        completed.append(cmd[0]+' '+cmd[1])
    return f'Created isolated {plan.backend} VM {plan.vm_id}; configure network, OS hardening and verify isolation before Coolify team assignment'


def add_cli(sub):
    p=sub.add_parser('provision-vm',help='Create a new isolated VM on local Incus or Proxmox hypervisor')
    p.add_argument('--backend',required=True,choices=('incus','proxmox'))
    p.add_argument('--name',required=True,help='Incus instance name or Proxmox target VMID')
    p.add_argument('--template',required=True,help='Incus image or Proxmox template VMID')
    p.add_argument('--cpus',type=int,required=True);p.add_argument('--ram-mib',type=int,required=True)
    p.add_argument('--disk-gib',type=int,required=True)
    p.add_argument('--profile',default='default',help='Incus VM profile')
    p.add_argument('--yes',action='store_true')
    return p


def execute_cli(args):
    plan=plan_vm(args.backend,args.name,args.cpus,args.ram_mib,args.disk_gib,args.template,args.profile)
    if not args.yes:
        return 'Plan only (supply --yes to execute):\n'+'\n'.join(' '.join(cmd) for cmd in plan.command_sequence)
    return execute_vm(plan,approved=True)
