# SPDX-License-Identifier: Apache-2.0
"""Isolated observability stack generator. Explicit image digest policy."""
from __future__ import annotations

import json
from pathlib import Path
import re
import os
import secrets
import subprocess
import stat

DEFAULT_IMAGES=('grafana','loki','victoriametrics','alertmanager','blackbox')
DEFAULT_CONFIG=Path('/etc/cooler/observability.json')
IMAGE=re.compile(r'^[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}$')


def load(path:Path=DEFAULT_CONFIG) -> dict:
    path=Path(path)
    if path.is_symlink() or path.stat().st_mode & 0o022:
        raise PermissionError('Observability config symlinks/group-write forbidden')
    obj=json.loads(path.read_text())
    if obj.get('schema')!=1:
        raise ValueError('Observability schema must be 1')
    images=obj.get('images')
    if not isinstance(images,dict) or any(x not in images or not isinstance(images[x],str) or not IMAGE.fullmatch(images[x]) for x in DEFAULT_IMAGES):
        raise ValueError('All observability images must be pinned by immutable digest')
    return obj


def stack(obj:dict) -> dict:
    images=obj['images']
    common={'read_only':True,'restart':'unless-stopped','tmpfs':['/tmp:rw,noexec,nosuid,size=64m'],'security_opt':['no-new-privileges:true'],  # nosec B108: Docker tmpfs mount, not host temp path
            'cap_drop':['ALL'],'logging':{'driver':'json-file','options':{'max-size':'10m','max-file':'3'}}}
    services={
      'cooler-victoriametrics':{**common,'image':images['victoriametrics'],'user':'10001:10001',
        'command':['-storageDataPath=/storage','-retentionPeriod=30d','-httpListenAddr=:8428'],
        'volumes':['./data/victoriametrics:/storage'],'networks':['observability']},
      'cooler-loki':{**common,'image':images['loki'],'user':'10001:10001',
        'command':['-config.file=/etc/loki/local-config.yaml'],
        'volumes':['./config/loki.yaml:/etc/loki/local-config.yaml:ro','./data/loki:/loki'],
        'networks':['observability']},
      'cooler-alertmanager':{**common,'image':images['alertmanager'],'user':'65534:65534',
        'command':['--config.file=/etc/alertmanager/alertmanager.yml','--storage.path=/alertmanager'],
        'volumes':['./config/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro','./data/alertmanager:/alertmanager'],
        'networks':['observability']},
      'cooler-blackbox':{**common,'image':images['blackbox'],'user':'65534:65534',
        'volumes':['./config/blackbox.yml:/etc/blackbox_exporter/config.yml:ro'],
        'command':['--config.file=/etc/blackbox_exporter/config.yml'],
        'networks':['observability']},
      'cooler-grafana':{**common,'image':images['grafana'],'user':'472:472',
        'environment':{'GF_SERVER_HTTP_PORT':'3000',
          'GF_SECURITY_ADMIN_PASSWORD__FILE':'/run/secrets/admin-password',
          'GF_AUTH_ANONYMOUS_ENABLED':'false','GF_USERS_ALLOW_SIGN_UP':'false',
          'GF_SECURITY_ALLOW_EMBEDDING':'false'},
        'volumes':['./data/grafana:/var/lib/grafana','./config/grafana-datasources.yaml:/etc/grafana/provisioning/datasources/cooler.yaml:ro',
                   './secrets/grafana-admin-password:/run/secrets/admin-password:ro'],
        'ports':['127.0.0.1:13000:3000'],'networks':['observability']},
    }
    # No externally bound metrics/log APIs: only a local Grafana port.
    return {'name':'cooler-observability', 'networks':{'observability':{'internal':True}}, 'services':services}


def files(obj:dict) -> dict[str,str]:
    return {
      'compose.json':json.dumps(stack(obj),indent=2)+'\n',
      'config/loki.yaml':'''auth_enabled: false
server:
  http_listen_port: 3100
common:
  path_prefix: /loki
  storage:
    filesystem:
      chunks_directory: /loki/chunks
      rules_directory: /loki/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
schema_config:
  configs:
    - from: '2024-01-01'
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h
limits_config:
  retention_period: 168h
compactor:
  working_directory: /loki/compactor
  retention_enabled: true
  delete_request_store: filesystem
''',
      'config/alertmanager.yml':'''global:
  resolve_timeout: 5m
route:
  receiver: unconfigured
receivers:
  - name: unconfigured
# No public endpoint or fictional notification destination is configured.
# Configure a real email/webhook receiver before relying on alerts.
''',
      'config/blackbox.yml':'''modules:
  https_2xx:
    prober: http
    timeout: 10s
    http:
      preferred_ip_protocol: ip4
      valid_status_codes: [200, 201, 202, 204, 301, 302]
''',
      'config/grafana-datasources.yaml':'''apiVersion: 1
datasources:
  - name: VictoriaMetrics
    type: prometheus
    access: proxy
    url: http://cooler-victoriametrics:8428
    isDefault: true
    editable: false
  - name: Loki
    type: loki
    access: proxy
    url: http://cooler-loki:3100
    editable: false
''',
    }


def scaffold(config:dict, output:Path, *, approved:bool):
    if not approved:
        raise PermissionError('Scaffold needs --yes')
    output=Path(output).resolve()
    if output.is_symlink() or (output.exists() and any(output.iterdir())):
        raise RuntimeError('Output directory must be new or empty; will not overwrite existing deployment')
    output.mkdir(mode=0o700,parents=True,exist_ok=True)
    for sub in ('config','secrets','data/grafana','data/loki','data/victoriametrics','data/alertmanager'):
        (output/sub).mkdir(mode=0o700,parents=True,exist_ok=True)
    for filename,content in files(config).items():
        p=output/filename
        p.write_text(content)
        p.chmod(0o600 if filename.endswith('json') else 0o644)
    secret_file=output/'secrets/grafana-admin-password'
    secret_file.write_text(secrets.token_urlsafe(42)+'\n')
    secret_file.chmod(0o600)
    # Ownership stays untouched in a read-only scaffold operation. Apply must
    # explicitly confirm rootful Docker before mapping container numeric UIDs.
    (output/'.cooler-stack').write_text('cooler-observability-v1\n')
    (output/'.cooler-stack').chmod(0o600)
    return f'Created stack skeleton at {output}; verify data volume ownership before deploying'


def apply_stack(directory:Path, *, approved:bool, runner=subprocess.run) -> str:
    """Explicit first-deploy for previously scaffolded stack on rootful Docker.

    This is not a generic Compose runner: only Cooler-generated stack files and
    controlled empty/new volumes are accepted. rootless Docker is refused.
    """
    if not approved:
        raise PermissionError('Explicit --yes required')
    if os.geteuid()!=0:
        raise PermissionError('Observability apply requires root')
    folder=Path(directory).resolve(strict=True)
    if folder.is_symlink() or not (folder/'.cooler-stack').is_file():
        raise PermissionError('Not a Cooler-rendered observability stack')
    if (folder/'.cooler-stack').read_text()!='cooler-observability-v1\n':
        raise PermissionError('Unknown stack marker')
    if folder.stat().st_uid!=0 or folder.stat().st_mode & 0o022:
        raise PermissionError('Stack directory must be root-owned and not group/world writable')
    compose=folder/'compose.json'
    if compose.is_symlink() or not compose.is_file() or compose.stat().st_mode & 0o022:
        raise PermissionError('Invalid generated Compose file')
    data=json.loads(compose.read_text())
    if data.get('name')!='cooler-observability' or set(data.get('services',{})) != set(stack({'images':{name:'example/image@sha256:'+'f'*64 for name in DEFAULT_IMAGES}})['services']):
        raise PermissionError('Refusing to apply unexpected Compose stack')
    import shutil
    if not shutil.which('docker'):
        raise RuntimeError('Docker daemon/CLI is missing')
    info=runner(['docker','info','--format','{{json .SecurityOptions}}'],capture_output=True,text=True,timeout=20)
    if info.returncode:
        raise RuntimeError('Docker daemon unavailable')
    try:
        security=json.loads(info.stdout)
    except (ValueError,TypeError):
        raise RuntimeError('Cannot interpret Docker runtime security options')
    if any('rootless' in str(x) for x in security):
        raise RuntimeError('rootless Docker requires explicit mapped-ID volume setup; refusing automatic chown')
    # Own only pre-created internal data directories, never Coolify's paths.
    users={'grafana':472,'loki':10001,'victoriametrics':10001,'alertmanager':65534}
    for sub,uid in users.items():
        path=folder/'data'/sub
        if path.is_symlink() or not path.is_dir() or any(path.iterdir()):
            raise PermissionError('Data directory must be new, empty and not a symlink: '+str(path))
    for sub,uid in users.items():
        path=folder/'data'/sub
        os.chown(path,uid,uid)
        os.chmod(path,0o700)
    # Grafana can read only its own password; no one else should see it.
    secret=folder/'secrets/grafana-admin-password'
    secrets_dir=secret.parent
    if secret.is_symlink() or not secret.is_file() or secrets_dir.is_symlink():
        raise PermissionError('Unsafe Grafana credential path')
    os.chown(secrets_dir,472,472);os.chmod(secrets_dir,0o700)
    os.chown(secret,472,472);os.chmod(secret,0o400)
    def command(parts,timeout):
        p=runner(['docker','compose','-f',str(compose),*parts],cwd=folder,capture_output=True,text=True,timeout=timeout)
        if p.returncode:
            raise RuntimeError('Observability Compose operation failed; inspect Docker health/logs; no destructive rollback attempted')
    command(['config','--quiet'],30)
    command(['pull'],600)
    command(['up','-d'],120)
    return 'Observability containers started; verify each service health and configure log shippers, alerts and backups before production use'


def register(sub):
    p=sub.add_parser('observability',help='Generate digest-pinned Loki/Grafana/metrics stack')
    p.add_argument('--config',type=Path,default=DEFAULT_CONFIG)
    x=p.add_subparsers(dest='obs_cmd',required=True)
    x.add_parser('plan')
    render=x.add_parser('render');render.add_argument('--output',type=Path,required=True);render.add_argument('--yes',action='store_true')
    apply_cmd=x.add_parser('apply');apply_cmd.add_argument('--directory',type=Path,required=True);apply_cmd.add_argument('--yes',action='store_true')
    return p


def execute(args):
    if args.obs_cmd=='apply':
        return apply_stack(args.directory,approved=args.yes)
    config=load(args.config)
    if args.obs_cmd=='plan':
        return json.dumps({'services':list(stack(config)['services']),'network':'internal','public_listeners':['127.0.0.1:13000'],'images':config['images']},indent=2)
    if args.obs_cmd=='render':
        return scaffold(config,args.output,approved=args.yes)
    raise ValueError('Unknown observability command')
