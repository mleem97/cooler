"""Curses TUI. Uses the exact service backend as the CLI."""
from __future__ import annotations

import curses
import subprocess
import sys
from .services import SERVICES, status, operate, logs, install_service, repair_edge
from .audit import host_audit, format_findings
from .manager import plan, format_plan
from .runtime import command_exists


def _safe_add(window, y: int, x: int, text: str, attr=0):
    height, width = window.getmaxyx()
    if 0 <= y < height and 0 <= x < width - 1:
        try:
            window.addnstr(y, x, text, max(0, width - x - 1), attr)
        except curses.error:
            pass


def _detail(stdscr, title: str, body: str):
    lines = body.splitlines() or ["(empty)"]
    offset = 0
    while True:
        h, w = stdscr.getmaxyx()
        stdscr.erase()
        _safe_add(stdscr, 0, 1, title, curses.A_BOLD)
        _safe_add(stdscr, 1, 1, "↑/↓ scroll · q/Enter close")
        for i, line in enumerate(lines[offset:offset+max(0, h-4)]):
            _safe_add(stdscr, i+3, 1, line)
        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord('q'), 10, 13, 27):
            return
        if key in (curses.KEY_DOWN, ord('j')):
            offset = min(max(0, len(lines)-(h-4)), offset+1)
        if key in (curses.KEY_UP, ord('k')):
            offset = max(0, offset-1)


def _ask(stdscr, message: str) -> bool:
    h, _ = stdscr.getmaxyx()
    _safe_add(stdscr, h-1, 1, message + "  [y] Yes / other No", curses.A_REVERSE)
    stdscr.refresh()
    return stdscr.getch() in (ord('y'), ord('Y'))


def _input(stdscr, label: str) -> str:
    h, w = stdscr.getmaxyx()
    stdscr.move(h-1, 0)
    stdscr.clrtoeol()
    _safe_add(stdscr, h-1, 0, label)
    stdscr.refresh()
    curses.echo()
    try:
        curses.curs_set(1)
        value = stdscr.getstr(h-1, min(len(label), w-2), max(1, w-len(label)-3)).decode(errors='replace')
    finally:
        curses.noecho()
        curses.curs_set(0)
    return value.strip()



def _sharing_panel(stdscr):
    """Local operator queue; all privileged writes use the same Store as CLI."""
    from .sharing import Store, assign_via_official_cli
    import getpass
    db = Store()
    position = 0
    message = "Read-only until an action is confirmed. Dedicated VMs only."
    while True:
        h,w = stdscr.getmaxyx()
        stdscr.erase()
        _safe_add(stdscr,0,1,'Cooler · Team capacity requests (operator only)',curses.A_BOLD)
        _safe_add(stdscr,1,1,'↑↓ select  n request  a approve  g assign  d deny  r revoke  f finalize')
        _safe_add(stdscr,2,1,'p add pool  e add isolated VM  q back | NEVER share a Docker host')
        try:
            data=db.snapshot()
            requests=data['requests']
            pools=data['pools']
            endpoints=data['endpoints']
        except FileNotFoundError:
            requests=[];pools=[];endpoints=[]
        except (OSError,ValueError,PermissionError) as err:
            _detail(stdscr,'Sharing inventory unavailable',str(err))
            return
        position = min(max(0,len(requests)-1), position)
        _safe_add(stdscr,3,1,f"Pools: {len(pools)} · Dedicated VMs: {len(endpoints)} · Requests: {len(requests)}")
        scroll=max(0,min(position-4,len(requests)-max(1,h-7)))
        for idx,item in enumerate(requests[scroll:scroll+max(1,h-7)]):
            i=scroll+idx
            line=f"{item['id'][:8]}  team={item['team_id']}  pool={item['pool_id']:14}  {item['status']:20}  {item['endpoint_id'] or '-'}"
            _safe_add(stdscr,4+idx,1,line,curses.A_REVERSE if i==position else 0)
        _safe_add(stdscr,h-1,1,message[:max(1,w-2)])
        stdscr.refresh()
        key=stdscr.getch()
        if key in (ord('q'),27): return
        if key in (curses.KEY_DOWN,ord('j')):position=min(max(0,len(requests)-1),position+1);continue
        if key in (curses.KEY_UP,ord('k')):position=max(0,position-1);continue
        item=requests[position] if requests else None
        operator=getpass.getuser()
        try:
            if key==ord('p'):
                pool=_input(stdscr,'Pool ID: ')
                label=_input(stdscr,'Pool label: ')
                platform=_input(stdscr,'Platform (proxmox/incus/kvm/other): ')
                if _ask(stdscr,f'Register physical pool {pool}?'):
                    db.pool_add(pool,label,platform,operator)
                    message=f'Pool {pool} registered'
            elif key==ord('e'):
                ep=_input(stdscr,'VM endpoint ID: ')
                pool=_input(stdscr,'Physical pool ID: ')
                kind=_input(stdscr,'VM kind (proxmox-vm/incus-vm/kvm-vm/vm): ')
                address=_input(stdscr,'VM address: ')
                ssh_user=_input(stdscr,'SSH user: ') or 'root'
                port=int(_input(stdscr,'SSH port [22]: ') or '22')
                attestor=_input(stdscr,'Who verified isolation? ')
                if _ask(stdscr,'Dedicated VM & separate Docker/filesystem/network verified?'):
                    db.endpoint_add(ep,pool,kind,address,ssh_user,port,attestor,operator)
                    message=f'VM {ep} registered (operator attestation)'
            elif key==ord('n'):
                team=int(_input(stdscr,'Coolify team ID: '))
                pool=_input(stdscr,'Physical pool ID: ')
                requester=_input(stdscr,'Requester (metadata): ')
                purpose=_input(stdscr,'Purpose: ')
                if _ask(stdscr,f'Record request for team {team}?'):
                    rid=db.request(team,pool,requester,purpose,operator)
                    message=f'Request {rid} recorded'
            elif not item:
                message='No request selected'
            elif key==ord('a'):
                endpoint=_input(stdscr,'Available dedicated VM ID: ')
                reviewer=_input(stdscr,'Reviewer: ')
                if _ask(stdscr,f'Approve team {item["team_id"]} for {endpoint}?'):
                    db.approve(item['id'],endpoint,reviewer,operator)
                    message='Approved. Dedicated VM reserved.'
            elif key==ord('g'):
                context=_input(stdscr,'Official Coolify CLI context for team: ')
                key_uuid=_input(stdscr,'Private-key UUID already in that team: ')
                if _ask(stdscr,'REGISTER remote VM? May validate/install Docker on VM'):
                    remote=assign_via_official_cli(db,item['id'],context=context,key_uuid=key_uuid,operator=operator)
                    message=f'Registered remote Coolify server {remote}'
            elif key==ord('d'):
                reason=_input(stdscr,'Rejection reason: ')
                if _ask(stdscr,'Deny selected request?'):
                    db.deny(item['id'],reason,operator)
                    message='Request denied; reservation released'
            elif key==ord('r'):
                if _ask(stdscr,'Mark for REVOKE? Must manually remove Coolify access'):
                    db.revoke(item['id'],operator)
                    message='Revocation pending; remove external access before finalizing'
            elif key==ord('f'):
                if _ask(stdscr,'CONFIRM remote Coolify/SSH access removed and VM wiped?'):
                    db.finalize_revoke(item['id'],operator)
                    message='Offboarding recorded; endpoint available'
        except Exception as exc:
            message=f'Error: {exc}'


def _runners_panel(stdscr):
    """View configured runner pools, plan, and explicitly authorize deploy/reconcile."""
    from .runners import load_policy, arc_values, apply_arc
    from .forgejo_runners import token_file_read, dry_plan, reconcile
    from .runners_cli import _assert_context
    from pathlib import Path
    import json
    position=0;message="Read-only by default. Configure /etc/cooler/runners.json first."
    while True:
        stdscr.erase();h,w=stdscr.getmaxyx()
        _safe_add(stdscr,0,1,'Cooler · GitHub ARC and Forgejo runner pools',curses.A_BOLD)
        _safe_add(stdscr,1,1,'↑↓ select  p plan  d deploy/reconcile  q back | isolated namespaces only')
        try:
            items,_=load_policy()
        except (OSError,ValueError,PermissionError) as e:
            _detail(stdscr,'Runner policy missing/invalid',str(e));return
        position=min(max(position,0),len(items)-1)
        for i,pool in enumerate(items[:max(1,h-4)]):
            _safe_add(stdscr,2+i,1,f'{pool.provider:8} {pool.instance:12} {pool.repo:24} {pool.job_class:12} 0..{pool.max_runners}',curses.A_REVERSE if position==i else 0)
        _safe_add(stdscr,h-1,1,message[:max(1,w-2)])
        stdscr.refresh();key=stdscr.getch()
        if key in (ord('q'),27):return
        if key in (ord('j'),curses.KEY_DOWN):position=min(position+1,len(items)-1);continue
        if key in (ord('k'),curses.KEY_UP):position=max(position-1,0);continue
        pool=items[position]
        try:
            if key==ord('p'):
                _detail(stdscr,'Runner desired policy',json.dumps(arc_values(pool),indent=2) if pool.provider=='github' else repr(pool))
            elif key==ord('d'):
                ctx=_input(stdscr,'Current Kubernetes context: ')
                _assert_context(ctx)
                if pool.provider=='github':
                    if _ask(stdscr,f'APPLY ARC to {pool.repo} on {ctx}?'):
                        message=apply_arc(pool,approved=True)
                else:
                    tokenpath=_input(stdscr,'Forgejo API token FILE: ')
                    token=token_file_read(Path(tokenpath))
                    tasks=dry_plan(pool,token)
                    _detail(stdscr,'Queued ephemeral runners',json.dumps(tasks,indent=2))
                    if tasks and _ask(stdscr,f'Create up to {len(tasks)} ephemeral runner jobs?'):
                        message='; '.join(reconcile(pool,token,approved=True))
        except Exception as e:
            message=f'Error: {e}'


def _security_panel(stdscr):
    from .security import plan, apply, rollback
    import json
    msg='Read-only baseline inspection. Never touches SSH/firewall/Docker.'
    while True:
        h,w=stdscr.getmaxyx();stdscr.erase()
        _safe_add(stdscr,0,1,'Cooler · Host Security',curses.A_BOLD)
        _safe_add(stdscr,1,1,'a apply reversible kernel baseline  r rollback  q back')
        data=plan()
        for idx,item in enumerate(data['controls'][:max(1,h-4)]):
            _safe_add(stdscr,2+idx,1,f"{item['result']:7} {item['id']:46} actual={item['actual'] or 'N/A'} target={item['target']}")
        _safe_add(stdscr,h-1,1,msg[:max(1,w-2)]);stdscr.refresh()
        key=stdscr.getch()
        if key in (ord('q'),27):return
        try:
            if key==ord('a') and _ask(stdscr,'APPLY kernel baseline? SSH/firewall unchanged.'):
                msg=apply(approved=True)
            elif key==ord('r') and _ask(stdscr,'ROLL BACK Cooler kernel baseline?'):
                msg=rollback(approved=True)
        except Exception as e:msg=f'Error: {e}'


def _backup_panel(stdscr):
    from .backup import load, _call
    import json
    msg='Restic needs /etc/cooler/backup.json and configured repository.'
    while True:
        stdscr.erase();h,w=stdscr.getmaxyx()
        _safe_add(stdscr,0,1,'Cooler · Restic Backup',curses.A_BOLD)
        _safe_add(stdscr,1,1,'s snapshots  b backup  c check  q back  (explicit confirmation)')
        try:
            conf=load()
            _safe_add(stdscr,3,1,f"Repository configured | paths: {len(conf['paths'])} | passwords hidden")
        except Exception as e:
            conf=None;_safe_add(stdscr,3,1,'Configuration unavailable: '+str(e)[:max(1,w-30)])
        _safe_add(stdscr,h-1,1,msg[:max(1,w-2)]);stdscr.refresh();key=stdscr.getch()
        if key in (ord('q'),27):return
        if conf is None:continue
        try:
            if key==ord('s'):
                _detail(stdscr,'Recent Restic snapshots',_call(['snapshots','--json'],conf))
            elif key==ord('b') and _ask(stdscr,'BACKUP configured directories now?'):
                excluded=[f'--exclude={x}' for x in conf.get('excludes',[])]
                msg=_call(['backup','--one-file-system','--tag','cooler',*excluded,'--',*conf['paths']],conf)[-100:]
            elif key==ord('c') and _ask(stdscr,'CHECK remote Restic repository now?'):
                msg=_call(['check'],conf)[-100:]
        except Exception as e:msg=f'Error: {e}'


def _observability_panel(stdscr):
    from .observability import load, stack, scaffold
    from pathlib import Path
    import json
    msg='Digest-pinned images required; no services started by default.'
    while True:
        stdscr.erase();h,w=stdscr.getmaxyx()
        _safe_add(stdscr,0,1,'Cooler · Observability (Grafana/Loki/metrics)',curses.A_BOLD)
        _safe_add(stdscr,1,1,'p plan  r generate files in NEW empty directory  q back')
        try:
            conf=load()
            services=list(stack(conf)['services'])
            for i,name in enumerate(services):_safe_add(stdscr,3+i,1,name)
        except Exception as e:
            conf=None;_safe_add(stdscr,3,1,'Config unavailable: '+str(e)[:max(1,w-25)])
        _safe_add(stdscr,h-1,1,msg[:max(1,w-2)]);stdscr.refresh();key=stdscr.getch()
        if key in (ord('q'),27):return
        if conf is None:continue
        try:
            if key==ord('p'):_detail(stdscr,'Observability plan',json.dumps(stack(conf),indent=2))
            elif key==ord('r'):
                dest=_input(stdscr,'NEW directory (absolute): ')
                if Path(dest).is_absolute() and _ask(stdscr,'GENERATE observability stack?'):
                    msg=scaffold(conf,Path(dest),approved=True)
        except Exception as e:msg=f'Error: {e}'


def _setup_panel(stdscr, initial: str | None = None):
    """Guided setup for one missing module or the whole stack, with preview."""

    from .setup import (CATALOG, read_config, selected, build_plan,
                        display, apply, plan_digest, sample_config,
                        preview_config, save_config, available_types)
    from pathlib import Path
    config_path = Path('/etc/cooler/setup.json')
    names = ['all', *CATALOG]
    selected_index = names.index(initial) if initial in CATALOG else 0
    message = ('Selected ' + initial + ': press n to configure, p to preview, '
               'a to install after approval.' if initial in CATALOG else
               'Read-only by default. Choose n to configure; p to preview.')
    while True:
        height, width = stdscr.getmaxyx()
        stdscr.erase()
        _safe_add(stdscr, 0, 1, 'Cooler · Guided setup and approval', curses.A_BOLD)
        _safe_add(stdscr, 1, 1, '↑↓ select  n configure  p preview  a install eligible missing  f config  q back')
        offset = max(0, min(selected_index - 4, len(names) - max(1, height - 5)))
        for i, name in enumerate(names[offset:offset + max(1, height - 5)]):
            _safe_add(stdscr, 3+i, 1, f"{'> ' if selected_index == offset+i else '  '}{name}",
                      curses.A_REVERSE if selected_index == offset+i else 0)
        _safe_add(stdscr, height-1, 1, message[:max(1, width-2)])
        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord('q'), 27):
            return
        if key in (ord('j'), curses.KEY_DOWN):
            selected_index = min(len(names)-1, selected_index+1)
            continue
        if key in (ord('k'), curses.KEY_UP):
            selected_index = max(0, selected_index-1)
            continue
        try:
            if key == ord('f'):
                path = _input(stdscr, 'Setup config path: ')
                if path:
                    config_path = Path(path).expanduser()
                    message = 'Configuration path changed; no files modified'
            elif key == ord('n'):
                config = read_config(config_path) if config_path.exists() else sample_config()
                if not config_path.exists() and initial in CATALOG:
                    for key in CATALOG:
                        config['modules'][key]['enabled'] = (key == initial)
                for attr, prompt in [('context','Coolify context'),('project_uuid','Project UUID'),
                                     ('server_uuid','Server UUID')]:
                    value = _input(stdscr, prompt + ' (blank=keep): ')
                    if value:
                        config['coolify'][attr] = value
                types = available_types(config) if command_exists('coolify') else set()
                for name in selected(names[selected_index], config):
                    choice = _ask(stdscr, f'Enable {name}?')
                    config['modules'][name]['enabled'] = choice
                    if choice and CATALOG[name].driver == 'coolify':
                        current = config['modules'][name].get('template_type') or (name if name in types else '')
                        picked = _input(stdscr, f'{name} type [{current or "none"}]: ')
                        config['modules'][name]['template_type'] = picked or current
                    if choice and name == 'wazuh':
                        manager = _input(stdscr, 'Existing Wazuh manager hostname: ')
                        if manager:
                            config.setdefault('specialized', {})['wazuh_manager'] = manager
                    if choice and name == 'actionsrunner':
                        context = _input(stdscr, 'Kubernetes context (already configured): ')
                        if context:
                            config.setdefault('specialized', {})['runner_kube_context'] = context
                diff = preview_config(config_path, config)
                _detail(stdscr, 'Local configuration proposal (not saved)', diff)
                if _ask(stdscr, 'SAVE the displayed config changes?'):
                    message = save_config(config_path, config, approved=True)
                else:
                    message = 'Not approved; local config unchanged'
            elif key in (ord('p'), ord('a')):
                if not config_path.is_file():
                    message = 'Setup not configured yet: press n to configure, preview and save first'
                    continue
                config = read_config(config_path)
                modules = selected(names[selected_index], config)
                specialized = key == ord('a') and _ask(stdscr, 'Include missing host-specific installers? May interrupt services.')
                steps = build_plan(config, modules, experimental_host=specialized)
                _detail(stdscr, 'Actual vs requested (scroll to review)', display(steps))
                if key == ord('a'):
                    if _ask(stdscr, 'APPLY exact preview? Existing services unchanged.'):
                        report = apply(config, modules, plan_digest(steps), approved=True, experimental_host=specialized)
                        _detail(stdscr, 'Deployment results; verify health in Coolify', '\n'.join(report))
                        message = 'Install calls completed; health and configuration need verification'
                    else:
                        message = 'Not approved; no changes'
        except Exception as error:
            _detail(stdscr, 'Setup blocked', str(error))
            message = 'Action blocked; no unapproved overwrite'



def _nightly_panel(stdscr):
    """Review nightly host changes and Coolify rollouts before executing."""
    from .nightly import snapshot, install, nightly_scan, rollout_plan, rollout_apply
    from pathlib import Path
    import json
    message = 'Read-only by default. Root is required for installation.'
    while True:
        stdscr.erase()
        height, width = stdscr.getmaxyx()
        _safe_add(stdscr, 0, 1, 'Cooler · Debian/Ubuntu nightly security', curses.A_BOLD)
        _safe_add(stdscr, 1, 1, 'p preview  i install with approval  s Trivy scan  r approved rollout  q back')
        _safe_add(stdscr, 3, 1, 'APT index 01:15 · unattended-upgrades 02:15 · Trivy 03:30')
        _safe_add(stdscr, 4, 1, 'Never blindly upgrade Docker or reboot; changes require preview.')
        _safe_add(stdscr, height-1, 1, message[:max(1,width-2)])
        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord('q'), 27):
            return
        try:
            if key == ord('p'):
                _detail(stdscr, 'Actual host configuration vs desired', json.dumps(snapshot(), indent=2))
                message = 'Preview only; nothing changed'
            elif key == ord('i'):
                proposed = snapshot()
                _detail(stdscr, 'Review ALL host file changes', json.dumps(proposed, indent=2))
                if _ask(stdscr, 'INSTALL shown APT packages/config/timers on THIS HOST?'):
                    message = install(approve=proposed['approve'], yes=True)
                else:
                    message = 'Rejected; no installation'
            elif key == ord('s'):
                if _ask(stdscr, 'Run Trivy scan now and write a private report?'):
                    results = nightly_scan()
                    _detail(stdscr, 'Trivy image report', json.dumps(results, indent=2))
                    message = 'Scan completed; any failure is visible in the report'
            elif key == ord('r'):
                policy = _input(stdscr, 'Local approved policy file (absolute path): ')
                if not Path(policy).is_absolute():
                    message = 'Absolute policy path required'
                    continue
                proposed = rollout_plan(Path(policy))
                _detail(stdscr, 'Coolify image rollout preview', json.dumps(proposed, indent=2))
                if _ask(stdscr, 'REQUEST exact reviewed Coolify image rollout?'):
                    _detail(stdscr, 'Deployment requests; verify health in Coolify',
                            '\n'.join(rollout_apply(Path(policy), proposed['approve'], yes=True)))
                    message = 'Requests sent; actual deployment health requires verification'
                else:
                    message = 'No rollout requested'
        except Exception as exc:
            message = 'Action blocked: ' + str(exc)

def _run(stdscr):
    curses.curs_set(0)
    stdscr.keypad(True)
    choice = 0
    last = "Read-only dashboard. Changes require confirmation."
    while True:
        h, w = stdscr.getmaxyx()
        stdscr.erase()
        _safe_add(stdscr, 0, 1, "COOLER · Coolify Maintenance & Security", curses.A_BOLD)
        _safe_add(stdscr, 1, 1, "↑↓  s start  r restart  x stop  l logs  i install(beta)  h recover  a audit  p plan  t sharing  R runners  S security  B backup  O observability  W wizard  N nightly  c Coolify  q quit")
        first = max(0, min(choice-5, len(SERVICES)-max(1,h-5)))
        if h < 8 or w < 60:
            _safe_add(stdscr, 3, 1, "Enlarge terminal (minimum 60x8)")
        else:
            for k, entry in enumerate(SERVICES[first:first+max(1,h-5)]):
                idx = first + k
                st = status(entry.name)
                marker = "●" if st.ready else "○"
                row = f"{marker} {entry.name:28} {st.state:13} {st.health:10} {entry.description[:25]}"
                _safe_add(stdscr, 3+k, 1, row, curses.A_REVERSE if idx == choice else 0)
        _safe_add(stdscr, h-1, 1, last[:max(1,w-2)])
        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord('q'), 27): return
        if key in (curses.KEY_DOWN, ord('j')): choice = min(len(SERVICES)-1, choice+1); continue
        if key in (curses.KEY_UP, ord('k')): choice = max(0, choice-1); continue
        target = SERVICES[choice].name
        try:
            if key == ord('l'):
                _detail(stdscr, f"Logs · {target}", logs(target, 100))
            elif key in (ord('s'), ord('r'), ord('x')):
                act = {ord('s'): 'start', ord('r'): 'restart', ord('x'): 'stop'}[key]
                if _ask(stdscr, f"{act} {target}?"):
                    last = operate(target, act)
            elif key == ord('i'):
                if _ask(stdscr, f"Run beta installer for {target}? May interrupt services"):
                    if target == 'coolify-actionsrunner':
                        from .actionsrunner import install as install_controller_service
                        from .runners import DEFAULT_POLICY
                        from pathlib import Path
                        context=_input(stdscr, 'EXACT Kubernetes context: ')
                        last=install_controller_service(policy=DEFAULT_POLICY,
                           kubeconfig=Path('/etc/cooler/kubeconfig'),context=context,
                           approved=True,experimental=True)
                    else:
                        manager = _input(stdscr, "Existing Wazuh manager: ") if target == 'coolify-wazuh' else None
                        last = install_service(target, manager=manager, experimental=True)
            elif key == ord('h'):
                if _ask(stdscr, "Start stopped edge services? No provisioning"):
                    _detail(stdscr, "Edge recovery", "\n".join(repair_edge()))
            elif key == ord('a'):
                _detail(stdscr, "Host security audit (read-only)", format_findings(host_audit()))
            elif key == ord('p'):
                _detail(stdscr, "Edge plan (read-only)", format_plan(plan('edge')))
            elif key == ord('t'):
                _sharing_panel(stdscr)
            elif key == ord('R'):
                _runners_panel(stdscr)
            elif key == ord('S'):
                _security_panel(stdscr)
            elif key == ord('B'):
                _backup_panel(stdscr)
            elif key == ord('O'):
                _observability_panel(stdscr)
            elif key == ord('W'):
                _setup_panel(stdscr)
            elif key == ord('N'):
                _nightly_panel(stdscr)
            elif key == ord('c'):
                if command_exists('coolify'):
                    p = subprocess.run(['coolify', 'resource', 'list'], capture_output=True, text=True, timeout=45)
                    _detail(stdscr, 'Coolify resources · official CLI', (p.stdout + '\n' + p.stderr)[-18000:])
                else:
                    _detail(stdscr, 'Coolify CLI', 'Not installed. See https://coolify.io/docs/cli/installation')
            elif key == ord('u'):
                from .updater import update
                _detail(stdscr, 'Published stable Cooler update', update(check=True))
            elif key == ord('U'):
                if _ask(stdscr, 'Update Cooler from GitHub with verified provenance? Requires gh CLI'):
                    from .updater import update
                    last = update(require_attestation=True)
        except Exception as exc:
            last = f"Error: {exc}"


def run_tui():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise RuntimeError("TUI needs an interactive terminal")
    from .live_ui import run as live_dashboard
    curses.wrapper(live_dashboard)
