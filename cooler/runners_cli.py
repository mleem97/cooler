# SPDX-License-Identifier: Apache-2.0
"""Runner controller CLI commands; all dangerous operations are explicit."""
from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import subprocess
from .runners import DEFAULT_POLICY, arc_values, load_policy, apply_arc, namespace_templates, install_controller
from .forgejo_runners import fetch_queue, dry_plan, reconcile, token_file_read


def register(sub):
    p=sub.add_parser('runners',help='GitHub ARC + Forgejo runner policies and scaling')
    p.add_argument('--policy',type=Path,default=DEFAULT_POLICY,help='Versioned JSON runner policy')
    sp=p.add_subparsers(dest='runners_cmd',required=True)
    sp.add_parser('validate',help='Validate quotas, classes and provider isolation')
    ls=sp.add_parser('list',help='List configured pools');ls.add_argument('--json',action='store_true')
    pl=sp.add_parser('plan',help='Produce desired configuration; no cluster changes')
    pl.add_argument('--instance');pl.add_argument('--json',action='store_true')
    ren=sp.add_parser('render',help='Print GitHub ARC Helm values for selected pool')
    for pp in (ren,):
        pp.add_argument('--instance',required=True);pp.add_argument('--repo',required=True);pp.add_argument('--class',dest='job_class',required=True)
    deploy=sp.add_parser('deploy',help='Deploy GitHub ARC scale-set with pinned chart')
    deploy.add_argument('--instance',required=True);deploy.add_argument('--repo',required=True);deploy.add_argument('--class',dest='job_class',required=True)
    deploy.add_argument('--kube-context',required=True,help='Must equal current Kubernetes context')
    deploy.add_argument('--yes',action='store_true')
    boot=sp.add_parser('bootstrap',help='Generate or explicitly create runner namespace, quota and ingress deny')
    boot.add_argument('--instance',required=True)
    boot.add_argument('--apply',action='store_true')
    boot.add_argument('--kube-context')
    boot.add_argument('--yes',action='store_true')
    controller=sp.add_parser('install-controller',help='Install pinned official GitHub ARC cluster controller')
    controller.add_argument('--version',required=True)
    controller.add_argument('--kube-context',required=True)
    controller.add_argument('--yes',action='store_true')
    timer=sp.add_parser('timer',help='Manage protected one-minute Forgejo autoscaling systemd timer')
    timer.add_argument('action',choices=('install','remove','status'))
    timer.add_argument('--kube-context',help='Required for install')
    timer.add_argument('--yes',action='store_true')
    auto=sp.add_parser('autoscale',help='Reconcile all Forgejo pools (systemd timer target)')
    auto.add_argument('--once',action='store_true')
    auto.add_argument('--kube-context',required=True)
    auto.add_argument('--yes',action='store_true')
    auto.add_argument('--experimental',action='store_true')
    fj=sp.add_parser('forgejo',help='Forgejo repository-scoped ephemeral runner reconciliation')
    fj.add_argument('--instance',required=True);fj.add_argument('--repo',required=True);fj.add_argument('--class',dest='job_class',required=True)
    fj.add_argument('--token-file',type=Path,required=True,help='Root-/owner-only Forgejo API token')
    fj.add_argument('--kube-context',required=True)
    fj.add_argument('--apply',action='store_true',help='Create scoped Kubernetes Jobs (experimental)')
    fj.add_argument('--experimental',action='store_true')
    fj.add_argument('--yes',action='store_true')
    return p


def _get_pool(pools,instance,repo,job_class):
    for pool in pools:
        if (pool.instance,pool.repo,pool.job_class)==(instance,repo,job_class):
            return pool
    raise ValueError('Runner pool does not exist in validated policy')


def _assert_context(expected):
    result=subprocess.run(['kubectl','config','current-context'], capture_output=True,text=True,timeout=10)
    if result.returncode or result.stdout.strip()!=expected:
        raise PermissionError('Kubernetes context mismatch; refusing to target the wrong cluster')


def execute(args):
    cmd=args.runners_cmd
    if cmd=='timer':
        from .autoscale import install_timer, SYSTEMD_TIMER, SYSTEMD_SERVICE
        from .runtime import run as host_run
        from pathlib import Path
        import os
        if args.action=='status':
            p=host_run(['systemctl','is-enabled',SYSTEMD_TIMER.name],timeout=20)
            return f'{SYSTEMD_TIMER.name}: '+(p.out.strip() if p.code==0 else 'not enabled')
        if not args.yes or os.geteuid()!=0:
            raise PermissionError('Changing systemd timer requires root and --yes')
        if args.action=='install':
            if not args.kube_context:raise ValueError('--kube-context is required for install')
            _assert_context(args.kube_context)
            return install_timer(args.kube_context,approved=True)
        host_run(['systemctl','disable','--now',SYSTEMD_TIMER.name],timeout=30)
        for path in (SYSTEMD_TIMER,SYSTEMD_SERVICE):
            if path.is_file() and not path.is_symlink():
                if 'Cooler' not in path.read_text()[:250]:raise PermissionError('Unrecognized systemd unit; not removing')
                path.unlink()
        host_run(['systemctl','daemon-reload'],timeout=30)
        return 'Forgejo autoscaling timer removed'
    pools,policy=load_policy(args.policy)
    if cmd=='validate':
        return f'VALID: {len(pools)} pools, {len(policy["instances"])} instances, global max {policy["global_max_runners"]} runners'
    if cmd=='list':
        return json.dumps([asdict(p) for p in pools],indent=2) if args.json else '\n'.join(f'{p.provider:7} {p.instance:12} {p.repo:30} {p.job_class:12} label={p.label} max={p.max_runners}' for p in pools)
    if cmd=='plan':
        desired=[p for p in pools if not args.instance or p.instance==args.instance]
        if not desired:
            raise ValueError('No pool for requested instance')
        output=[{'pool':asdict(p),'helm_values':arc_values(p) if p.provider=='github' else None,
                 'forgejo_mode':'repo-scoped ephemerals (requires existing namespace/NetworkPolicy)' if p.provider=='forgejo' else None} for p in desired]
        return json.dumps(output,indent=2) if args.json else '\n'.join(f'{p["pool"]["provider"]} {p["pool"]["repo"]} {p["pool"]["label"]}: 0..{p["pool"]["max_runners"]} runners' for p in output)
    if cmd=='autoscale':
        from .autoscale import run_once
        if not (args.once and args.yes and args.experimental):
            raise PermissionError('Autoscale requires --once --experimental --yes')
        _assert_context(args.kube_context)
        return '\n'.join(run_once(pools,approved=True))
    if cmd=='bootstrap':
        templates=namespace_templates(pools,args.instance)
        if not args.apply:
            return json.dumps(templates,indent=2)
        if not args.yes or not args.kube_context:
            raise PermissionError('Namespace bootstrap requires --apply --yes --kube-context')
        _assert_context(args.kube_context)
        import subprocess
        name=templates[0]['metadata']['name']
        chk=subprocess.run(['kubectl','get','namespace',name],capture_output=True,text=True,timeout=20)
        if chk.returncode==0:
            raise RuntimeError('Namespace already exists; refusing to alter existing PodSecurity labels or policies')
        for document in templates:
            proc=subprocess.run(['kubectl','apply','-f','-'],input=json.dumps(document),capture_output=True,text=True,timeout=40)
            if proc.returncode:
                raise RuntimeError('Namespace bootstrap incomplete; inspect Kubernetes resources before retrying')
        return f'Created {name} with restricted PodSecurity/ResourceQuota/Ingress denial; configure explicit EGRESS allowlist before running Forgejo workers'
    if cmd=='install-controller':
        _assert_context(args.kube_context)
        return install_controller(version=args.version,approved=args.yes)
    pool=_get_pool(pools,args.instance,args.repo,args.job_class)
    if cmd=='render':
        return json.dumps(arc_values(pool),indent=2)
    if cmd=='deploy':
        if pool.provider!='github':
            raise ValueError('deploy is GitHub ARC only; use forgejo for Forgejo')
        _assert_context(args.kube_context)
        return apply_arc(pool,approved=args.yes)
    if cmd=='forgejo':
        if pool.provider!='forgejo':
            raise ValueError('forgejo subcommand only manages Forgejo policies')
        _assert_context(args.kube_context)
        token=token_file_read(args.token_file)
        if args.apply:
            if not (args.experimental and args.yes):
                raise PermissionError('Forgejo reconcile requires --experimental and --yes')
            # Current version enforces upper bounds for the selected pool.
            # Other pools are separately checked; Kubernetes ResourceQuota is the global hard fence.
            result=reconcile(pool,token,approved=True)
            return '\n'.join(result) if result else 'No missing ephemeral runner jobs'
        jobs=dry_plan(pool,token)
        return json.dumps(jobs,indent=2)
    raise ValueError(f'Unsupported runners operation: {cmd}')
