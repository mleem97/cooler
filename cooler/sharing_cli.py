# SPDX-License-Identifier: Apache-2.0
"""CLI facade for the operator-controlled sharing request/approval workflow."""
from __future__ import annotations

from datetime import datetime
import getpass
import json
from .sharing import Store, assign_via_official_cli, verify_context


def register(sub):
    p = sub.add_parser('sharing', help='Request and approve isolated VM capacity per Coolify team')
    x = p.add_subparsers(dest='sharing_cmd', required=True)
    a = x.add_parser('list', help='Read-only pools, endpoints, requests and audit log')
    a.add_argument('--json', action='store_true')
    pool = x.add_parser('pool', help='Register physical capacity pool; no provisioning')
    pool.add_argument('id'); pool.add_argument('--name', required=True)
    pool.add_argument('--platform', choices=('proxmox','incus','kvm','other'), required=True)
    pool.add_argument('--yes', action='store_true')
    ep = x.add_parser('endpoint', help='Register ALREADY isolated VM, not shared Docker host')
    ep.add_argument('id'); ep.add_argument('--pool', required=True)
    ep.add_argument('--kind', choices=('proxmox-vm','incus-vm','kvm-vm','vm'), required=True)
    ep.add_argument('--address', required=True); ep.add_argument('--ssh-user', default='root')
    ep.add_argument('--port', type=int, default=22); ep.add_argument('--attested-by', required=True)
    ep.add_argument('--isolation-attested', action='store_true'); ep.add_argument('--yes', action='store_true')
    req = x.add_parser('request', help='Operator records user request; NOT authenticated self-service')
    req.add_argument('--team-id', type=int, required=True); req.add_argument('--pool', required=True)
    req.add_argument('--requested-by', required=True); req.add_argument('--purpose', required=True)
    req.add_argument('--yes', action='store_true')
    ap = x.add_parser('approve', help='Reserve one dedicated VM for requested team')
    ap.add_argument('request_id'); ap.add_argument('--endpoint', required=True)
    ap.add_argument('--reviewer', required=True); ap.add_argument('--yes', action='store_true')
    deny = x.add_parser('deny'); deny.add_argument('request_id')
    deny.add_argument('--reason', required=True); deny.add_argument('--yes', action='store_true')
    ass = x.add_parser('assign', help='Register isolated VM in *verified* team Coolify context')
    ass.add_argument('request_id'); ass.add_argument('--context', required=True)
    ass.add_argument('--key-uuid', required=True)
    ass.add_argument('--yes', action='store_true')
    rec = x.add_parser('reconcile', help='Confirm existing remote server after ambiguous CLI result')
    rec.add_argument('request_id'); rec.add_argument('--context', required=True)
    rec.add_argument('--server-uuid', required=True); rec.add_argument('--yes', action='store_true')
    rev = x.add_parser('revoke', help='Mark assignment for external offboarding')
    rev.add_argument('request_id'); rev.add_argument('--yes', action='store_true')
    fin = x.add_parser('finalize-revoke', help='Free endpoint ONLY after remote access is removed')
    fin.add_argument('request_id'); fin.add_argument('--confirmed-remote-disabled', action='store_true')
    fin.add_argument('--yes', action='store_true')
    return p


def _server_check(context: str, expected_team_id: int, server_uuid: str, expected_ip: str):
    """Verify team AND server's remote address before manual reconciliation."""
    import subprocess
    from .sharing import _json_object, NAME
    if not NAME.fullmatch(context):
        raise ValueError('Invalid context')
    verify_context(context, expected_team_id)
    if not NAME.fullmatch(server_uuid):
        raise ValueError('Invalid server UUID')
    run = subprocess.run(['coolify', '--context', context, '--format', 'json', 'server', 'get', server_uuid],
                         text=True, capture_output=True, timeout=45, stdin=subprocess.DEVNULL)
    if run.returncode:
        raise RuntimeError('Cannot verify remote Coolify server')
    try:
        obj = _json_object(run.stdout)
    except (ValueError, json.JSONDecodeError) as err:
        raise RuntimeError('Remote Coolify server did not return valid JSON') from err
    if obj.get('uuid') != server_uuid or obj.get('ip') != expected_ip:
        raise ValueError('Remote server UUID/IP does not match approved isolated VM')


def execute(args, confirm, *, store: Store | None = None):
    db = store or Store()
    name = getpass.getuser()
    cmd = args.sharing_cmd
    if cmd == 'list':
        data = db.snapshot()
        if args.json:
            return json.dumps(data, indent=2)
        blocks = []
        for table in ('pools','endpoints','requests'):
            blocks.append(f'{table.upper()} ({len(data[table])})')
            for x in data[table]:
                blocks.append('  ' + ' '.join(f'{k}={v}' for k,v in x.items() if k not in ('purpose',)))
        blocks.append(f"Audit events: {len(data['events'])} (latest 100)")
        return '\n'.join(blocks)
    if not confirm(f'Sharing {cmd}: modify administrator inventory?', args.yes):
        return 'Aborted'
    if cmd == 'pool':
        db.pool_add(args.id, args.name, args.platform, name)
        return f'Pool {args.id} registered; no VM created'
    if cmd == 'endpoint':
        if not args.isolation_attested:
            raise ValueError('Refused: --isolation-attested required (VM, isolated Docker/filesystem/network)')
        db.endpoint_add(args.id, args.pool, args.kind, args.address, args.ssh_user, args.port,
                        args.attested_by, name)
        return f'Dedicated VM {args.id} recorded; security isolation not independently verified'
    if cmd == 'request':
        request_id = db.request(args.team_id, args.pool, args.requested_by, args.purpose, name)
        return f'Request submitted to local operator queue: {request_id}'
    if cmd == 'approve':
        db.approve(args.request_id, args.endpoint, args.reviewer, name)
        return f'{args.request_id} approved, VM reserved. Use sharing assign when ready.'
    if cmd == 'deny':
        db.deny(args.request_id, args.reason, name)
        return f'{args.request_id} denied'
    if cmd == 'assign':
        uuid = assign_via_official_cli(db, args.request_id, context=args.context,
                                       key_uuid=args.key_uuid, operator=name)
        return f'{args.request_id}: registered server {uuid} in team context {args.context}'
    if cmd == 'reconcile':
        item = db.get_for_assignment(args.request_id)
        if item['status'] != 'needs-review':
            raise ValueError('Reconcile only an ambiguous registration')
        _server_check(args.context,item['team_id'],args.server_uuid,item['address'])
        db.assigned(args.request_id,args.context,args.server_uuid,name)
        return f'{args.request_id}: verified existing remote server and marked assigned'
    if cmd == 'revoke':
        db.revoke(args.request_id, name)
        return 'Revocation pending: remove user/team server access in Coolify, check volumes/credentials, then finalize.'
    if cmd == 'finalize-revoke':
        if not args.confirmed_remote_disabled:
            raise ValueError('Refused: confirm that Coolify remote access/SSH keys have been revoked')
        db.finalize_revoke(args.request_id, name)
        return f'{args.request_id}: endpoint released after operator attestation of remote offboarding'
    raise ValueError(f'Unsupported sharing command {cmd}')
