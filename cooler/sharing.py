# SPDX-License-Identifier: Apache-2.0
"""Operator-mediated capacity sharing for Coolify teams.

One *physical* pool may host several teams, but every Coolify server registered
for a team MUST be a separate, operator-attested VM with its own Docker daemon,
network, filesystem and SSH identity. This module does not bypass Coolify's team
ownership model, create VMs, or edit the Coolify database.
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import uuid

DB_PATH = Path("/var/lib/cooler/sharing.db")
IDENTIFIER = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$")
NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")
PLATFORMS = ("proxmox", "incus", "kvm", "other")
VM_KINDS = ("proxmox-vm", "incus-vm", "kvm-vm", "vm")
SCHEMA = """
CREATE TABLE IF NOT EXISTS pools (
  id TEXT PRIMARY KEY, label TEXT NOT NULL, platform TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY, pool_id TEXT NOT NULL REFERENCES pools(id),
  kind TEXT NOT NULL, address TEXT NOT NULL UNIQUE,
  ssh_user TEXT NOT NULL, ssh_port INTEGER NOT NULL,
  isolation_attested_by TEXT NOT NULL, isolation_attested_at TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'available'
);
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY, team_id INTEGER NOT NULL CHECK(team_id > 0),
  pool_id TEXT NOT NULL REFERENCES pools(id),
  requester TEXT NOT NULL, purpose TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  endpoint_id TEXT REFERENCES endpoints(id),
  reviewer TEXT, context TEXT, remote_uuid TEXT,
  created_at TEXT NOT NULL, changed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL,
  actor TEXT NOT NULL, event TEXT NOT NULL, request_id TEXT,
  info TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def identifier(value: str) -> str:
    if not IDENTIFIER.fullmatch(value):
        raise ValueError("Identifiers must be lowercase ASCII, 2-63 chars, letters/numbers/hyphens")
    return value


def human(value: str, field: str, limit: int = 200) -> str:
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= limit or any(ord(x) < 32 or ord(x) == 127 for x in value):
        raise ValueError(f"Invalid {field}")
    return value.strip()


def address(value: str) -> str:
    try:
        parsed = ipaddress.ip_address(value)
        if parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast or parsed.is_link_local:
            raise ValueError("VM address must be routable from Coolify")
        return str(parsed)
    except ValueError as ex:
        if "VM address" in str(ex):
            raise
    if not HOSTNAME.fullmatch(value) or ".." in value or len(value) > 253 or not all(0 < len(label) <= 63 and label[0].isalnum() and label[-1].isalnum() for label in value.split(".")):
        raise ValueError("Invalid VM hostname/IP")
    return value.lower()


def _rows(cur: sqlite3.Cursor) -> list[dict]:
    return [dict(row) for row in cur.fetchall()]


class Store:
    """Transactions and audit history. Production DB must be root-owned 0600."""
    def __init__(self, path: Path = DB_PATH, *, testing: bool = False):
        self.path = Path(path)
        self.testing = testing

    def connect(self, *, write: bool = False) -> sqlite3.Connection:
        if not self.testing and os.geteuid() != 0:
            raise PermissionError("Sharing inventory is administrator-only: sudo cooler sharing ...")
        if not self.testing and self.path != DB_PATH:
            raise PermissionError("Production database path is fixed")
        if not self.testing:
            self._prepare_parent(create=write)
        if not write and not self.path.is_file():
            raise FileNotFoundError("No sharing inventory; register a physical pool first")
        if self.path.is_symlink():
            raise PermissionError("Sharing database cannot be a symbolic link")
        if self.path.exists() and not self.testing:
            st = self.path.stat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
                raise PermissionError("Sharing database must be root-owned and mode 0600")
        # sqlite3 URI is used only for a trusted fixed or test path, not CLI input.
        if write:
            old = os.umask(0o077)
            try:
                con = sqlite3.connect(self.path, isolation_level=None, timeout=15)
            finally:
                os.umask(old)
            if not self.testing:
                self.path.chmod(0o600)
        else:
            con = sqlite3.connect(f"file:{self.path.as_posix()}?mode=ro", uri=True, isolation_level=None, timeout=15)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA trusted_schema=OFF")
        if write:
            con.executescript(SCHEMA)
        return con

    def _prepare_parent(self, *, create: bool):
        # Under /var/lib; fail if parent is a symlink or writable by untrusted users.
        for path in (Path('/var'), Path('/var/lib')):
            st = path.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise PermissionError(f"Unsafe system directory: {path}")
        if not self.path.parent.exists():
            if not create:
                return  # A read-only check never creates state.
            self.path.parent.mkdir(mode=0o700)
        st = self.path.parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise PermissionError("Sharing data directory must be root-owned 0700")

    def _write(self, event: str, actor: str, request_id: str | None, info: dict, operation):
        actor = human(actor, 'operator', 100)
        con = self.connect(write=True)
        try:
            con.execute("BEGIN IMMEDIATE")
            result = operation(con)
            con.execute("INSERT INTO events(at,actor,event,request_id,info) VALUES(?,?,?,?,?)",
                        (now(), actor, event, request_id, json.dumps(info, sort_keys=True)))
            con.commit()
            return result
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def pool_add(self, pool: str, label: str, platform: str, actor: str):
        identifier(pool); label = human(label, 'pool label', 100)
        if platform not in PLATFORMS:
            raise ValueError('Unsupported pool platform')
        def op(db):
            db.execute("INSERT INTO pools VALUES(?,?,?)", (pool, label, platform))
        self._write('pool-add', actor, None, {'pool': pool}, op)
        return pool

    def endpoint_add(self, endpoint: str, pool: str, kind: str, host: str, ssh_user: str,
                     ssh_port: int, attested_by: str, actor: str):
        identifier(endpoint); identifier(pool)
        if kind not in VM_KINDS:
            raise ValueError('Only isolated VM endpoints are supported; no shared Docker or LXC hosts')
        host = address(host)
        if not NAME.fullmatch(ssh_user):
            raise ValueError('Invalid SSH user')
        if not 1 <= ssh_port <= 65535:
            raise ValueError('Invalid SSH port')
        attested_by = human(attested_by, 'isolation attestor', 100)
        def op(db):
            db.execute("INSERT INTO endpoints VALUES(?,?,?,?,?,?,?,?,?)",
                       (endpoint, pool, kind, host, ssh_user, ssh_port, attested_by, now(), 'available'))
        self._write('endpoint-add', actor, None, {'endpoint': endpoint, 'pool': pool, 'kind': kind}, op)
        return endpoint

    def request(self, team_id: int, pool: str, requester: str, purpose: str, actor: str) -> str:
        identifier(pool)
        if not 0 < team_id < 2**31:
            raise ValueError('Team ID must be positive')
        requester = human(requester, 'requester', 100)
        purpose = human(purpose, 'purpose', 500)
        req_id = str(uuid.uuid4())
        def op(db):
            db.execute("INSERT INTO requests(id,team_id,pool_id,requester,purpose,status,created_at,changed_at) VALUES(?,?,?,?,?,?,?,?)",
                       (req_id, team_id, pool, requester, purpose, 'pending', now(), now()))
        self._write('request', actor, req_id, {'team_id': team_id, 'pool': pool}, op)
        return req_id

    @staticmethod
    def _request(db, request_id):
        row = db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if row is None:
            raise ValueError('Unknown request ID')
        return dict(row)

    def approve(self, request_id: str, endpoint: str, reviewer: str, actor: str):
        reviewer = human(reviewer, 'reviewer', 100)
        identifier(endpoint)
        def op(db):
            item = self._request(db, request_id)
            target = db.execute("SELECT * FROM endpoints WHERE id=?", (endpoint,)).fetchone()
            if item['status'] != 'pending' or not target or target['state'] != 'available' or target['pool_id'] != item['pool_id']:
                raise ValueError('Request or isolated endpoint not eligible for approval')
            db.execute("UPDATE endpoints SET state='reserved' WHERE id=?", (endpoint,))
            db.execute("UPDATE requests SET status='approved',endpoint_id=?,reviewer=?,changed_at=? WHERE id=?",
                       (endpoint, reviewer, now(), request_id))
        self._write('approve', actor, request_id, {'endpoint': endpoint, 'reviewer': reviewer}, op)

    def deny(self, request_id: str, reason: str, actor: str):
        reason = human(reason, 'rejection reason', 500)
        def op(db):
            item = self._request(db, request_id)
            if item['status'] not in ('pending','approved'):
                raise ValueError('Cannot deny active/unknown deployment')
            if item['endpoint_id']:
                db.execute("UPDATE endpoints SET state='available' WHERE id=?", (item['endpoint_id'],))
            db.execute("UPDATE requests SET status='denied',changed_at=? WHERE id=?", (now(), request_id))
        self._write('deny', actor, request_id, {'reason': reason}, op)

    def assigned(self, request_id: str, context: str, remote_uuid: str, actor: str):
        human(context, 'Coolify context', 100)
        human(remote_uuid, 'Coolify server UUID', 100)
        def op(db):
            item = self._request(db, request_id)
            if item['status'] not in ('approved','provisioning','needs-review'):
                raise ValueError('Request cannot be finalized')
            db.execute("UPDATE requests SET status='assigned',context=?,remote_uuid=?,changed_at=? WHERE id=?",
                       (context,remote_uuid,now(),request_id))
            db.execute("UPDATE endpoints SET state='assigned' WHERE id=?", (item['endpoint_id'],))
        self._write('assign-confirmed', actor, request_id, {'context': context, 'server_uuid': remote_uuid}, op)

    def transition(self, request_id: str, expected: str, target: str, actor: str):
        def op(db):
            item = self._request(db, request_id)
            if item['status'] != expected:
                raise ValueError('Unexpected workflow state; inspect request first')
            db.execute("UPDATE requests SET status=?,changed_at=? WHERE id=?", (target,now(),request_id))
        self._write('transition', actor, request_id, {'from': expected, 'to': target}, op)

    def revoke(self, request_id: str, actor: str):
        self.transition(request_id, 'assigned', 'revocation-pending', actor)

    def finalize_revoke(self, request_id: str, actor: str):
        def op(db):
            item = self._request(db, request_id)
            if item['status'] != 'revocation-pending':
                raise ValueError('Request is not awaiting offboarding')
            db.execute("UPDATE requests SET status='revoked',changed_at=? WHERE id=?", (now(), request_id))
            db.execute("UPDATE endpoints SET state='available' WHERE id=?", (item['endpoint_id'],))
        self._write('revoke-confirmed', actor, request_id, {'verified_external_offboarding': True}, op)

    def snapshot(self):
        db = self.connect()
        try:
            return {
                'pools': _rows(db.execute('SELECT * FROM pools ORDER BY id')),
                'endpoints': _rows(db.execute('SELECT * FROM endpoints ORDER BY id')),
                'requests': _rows(db.execute('SELECT * FROM requests ORDER BY created_at,id')),
                'events': _rows(db.execute('SELECT * FROM events ORDER BY id DESC LIMIT 100')),
            }
        finally:
            db.close()

    def get_for_assignment(self, request_id: str):
        db = self.connect()
        try:
            row = db.execute("SELECT r.*,e.address,e.ssh_port,e.ssh_user,e.kind,e.state AS endpoint_state FROM requests r JOIN endpoints e ON r.endpoint_id=e.id WHERE r.id=?", (request_id,)).fetchone()
        finally:
            db.close()
        if not row:
            raise ValueError('Request or approved endpoint not found')
        return dict(row)


def _json_object(blob: str) -> dict:
    parsed = json.loads(blob)
    if not isinstance(parsed, dict):
        raise ValueError('Expected JSON object from official Coolify CLI')
    return parsed


def verify_context(context: str, team_id: int, *, runner=None):
    runner = runner or subprocess.run
    if not NAME.fullmatch(context):
        raise ValueError('Invalid Coolify CLI context')
    argv = ['coolify', '--context', context, '--format', 'json', 'teams', 'current']
    try:
        proc = runner(argv, capture_output=True, text=True, timeout=45, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError('Could not verify official Coolify CLI context') from exc
    if proc.returncode:
        raise RuntimeError('Coolify context/team check failed (credentials/permissions/connection)')
    try:
        team = _json_object(proc.stdout)
        if type(team.get('id')) is not int or team['id'] != team_id:
            raise ValueError('Coolify context belongs to a DIFFERENT team: registration refused')
    except (json.JSONDecodeError, TypeError) as ex:
        raise RuntimeError('Could not verify Coolify team ID from CLI JSON') from ex


def assign_via_official_cli(store: Store, req_id: str, *, context: str, key_uuid: str,
                            operator: str, runner=None) -> str:
    """Registration only. Caller ensures a tested, isolated VM already exists.

    A nonzero mutation can have partially succeeded; mark needs-review instead
    of automatically retrying and potentially duplicating the Coolify server.
    """
    runner = runner or subprocess.run
    item = store.get_for_assignment(req_id)
    if item['status'] != 'approved' or item['endpoint_state'] != 'reserved':
        raise ValueError('Request not approved or isolated endpoint unavailable')
    if not re.fullmatch(r'[A-Za-z0-9-]{8,100}', key_uuid):
        raise ValueError('Invalid Coolify private key UUID')
    verify_context(context, item['team_id'], runner=runner)
    # Audit records that a remote side-effect may happen; no implicit retries.
    store.transition(req_id, 'approved', 'provisioning', operator)
    argv = ['coolify', '--context', context, '--format', 'json', 'server', 'add',
            f"cooler-{item['endpoint_id']}", item['address'], key_uuid,
            '--port', str(item['ssh_port']), '--user', item['ssh_user'], '--validate']
    try:
        result = runner(argv, capture_output=True, text=True, timeout=360,
                        stdin=subprocess.DEVNULL)
        if result.returncode:
            raise RuntimeError('Server creation/validation returned a failure; check Coolify UI before retry')
        details = _json_object(result.stdout)
        server_uuid = details.get('uuid')
        if not isinstance(server_uuid, str) or not re.fullmatch('[A-Za-z0-9_-]{6,100}', server_uuid):
            raise RuntimeError('CLI add result has no confirmed UUID; inspect Coolify manually')
        store.assigned(req_id, context, server_uuid, operator)
        return server_uuid
    except Exception:
        # Fail closed even if result/validation is ambiguous. Operator must reconcile.
        store.transition(req_id, 'provisioning', 'needs-review', operator)
        raise
