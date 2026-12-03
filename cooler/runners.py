# SPDX-License-Identifier: Apache-2.0
"""Runner policies, GitHub ARC rendering and Forgejo job planning.

This module *never* executes repository-supplied commands. Controller operations
require an explicit action, a validated local policy and trusted CLI credentials.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlparse

NAME = re.compile(r"^[a-z][a-z0-9-]{0,46}[a-z0-9]$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")
CPU = re.compile(r"^(?:[1-9][0-9]*m|[1-9][0-9]*)$")
MEM = re.compile(r"^[1-9][0-9]*(?:Mi|Gi)$")
LABEL = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
DEFAULT_POLICY = Path('/etc/cooler/runners.json')
ARC_CHART = 'oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set'
ARC_CONTROLLER_CHART = 'oci://ghcr.io/actions/actions-runner-controller-charts/gha-runner-scale-set-controller'


def _int(value, minimum, maximum, field):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f'{field} must be an integer between {minimum} and {maximum}')
    return value


def _name(value, field='identifier'):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError(f'Invalid {field}: use lowercase letters, digits and hyphens')
    return value


def _repo(value):
    if not isinstance(value, str) or not REPO.fullmatch(value) or '..' in value or value.startswith(('-', '.')):
        raise ValueError('Invalid owner/repository identifier')
    return value


def _url(value, *, github=False):
    if not isinstance(value, str):
        raise ValueError('URL is required')
    parsed = urlparse(value)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or (github and parsed.port not in (None, 443)):
        raise ValueError('Runner endpoints must be HTTPS without credentials/query/fragment/custom port')
    if github and parsed.hostname != 'github.com':
        raise ValueError('GitHub ARC instance must use github.com')
    if parsed.path not in ('', '/'):
        raise ValueError('Instance URL must not include a path')
    return value.rstrip('/')


def _positive_cpu(cpu: str) -> int:
    if not isinstance(cpu, str) or not CPU.fullmatch(cpu):
        raise ValueError('CPU must use millicores (500m) or whole cores (2)')
    return int(cpu[:-1]) if cpu.endswith('m') else int(cpu) * 1000


def _memory_mib(memory: str) -> int:
    if not isinstance(memory, str) or not MEM.fullmatch(memory):
        raise ValueError('Memory must use Mi or Gi (e.g. 512Mi, 4Gi)')
    return int(memory[:-2]) * (1024 if memory.endswith('Gi') else 1)


@dataclass(frozen=True)
class RunnerSet:
    instance: str
    provider: str
    repo: str
    job_class: str
    label: str
    min_runners: int
    max_runners: int
    cpu: str
    memory: str
    namespace: str
    auth_secret: str
    chart_version: str | None
    url: str
    runtime: str
    image: str | None
    token_file: str | None

    @property
    def helm_release(self) -> str:
        return f'cooler-{self.instance}-{self.repo.replace("/", "-").lower()}-{self.job_class}'[:53].rstrip('-')


def validate_policy(obj: dict) -> tuple[list[RunnerSet], dict]:
    """Strictly validate quota model, with no silent unlimited fallback."""
    if not isinstance(obj, dict) or obj.get('schema') != 1:
        raise ValueError('Runner policy schema must be 1')
    global_limit = _int(obj.get('global_max_runners'), 1, 200, 'global_max_runners')
    global_cpu = _int(obj.get('global_cpu_millicores'), 250, 400000, 'global_cpu_millicores')
    global_mem = _int(obj.get('global_memory_mib'), 128, 1048576, 'global_memory_mib')
    instances = obj.get('instances')
    if not isinstance(instances, list) or not instances:
        raise ValueError('At least one runner instance required')
    sets, seen_instances, seen_keys, allocated_by_instance = [], set(), set(), {}
    for ins in instances:
        if not isinstance(ins, dict):
            raise ValueError('Invalid runner instance')
        ident = _name(ins.get('id'), 'instance ID')
        if ident in seen_instances:
            raise ValueError('Duplicate runner instance')
        seen_instances.add(ident)
        provider = ins.get('provider')
        if provider not in ('github', 'forgejo'):
            raise ValueError('Runner provider must be github or forgejo')
        url = _url(ins.get('url'), github=provider == 'github')
        namespace = _name(ins.get('namespace'), 'Kubernetes namespace')
        secret = _name(ins.get('auth_secret'), 'Kubernetes secret')
        cap = _int(ins.get('max_runners'), 1, 200, 'instance max_runners')
        if any(other.get('namespace') == namespace for other in instances if other is not ins):
            raise ValueError('Each runner instance requires a dedicated Kubernetes namespace')
        allocated_by_instance[ident] = [cap, 0]
        version = ins.get('chart_version')
        if provider == 'github' and (not isinstance(version, str) or not VERSION.fullmatch(version)):
            raise ValueError('GitHub ARC chart_version must be explicitly pinned')
        if provider == 'forgejo' and version is not None:
            raise ValueError('Forgejo does not use a GitHub ARC chart')
        token_file=ins.get('token_file')
        if token_file is not None and (not isinstance(token_file,str) or not token_file.startswith('/') or '..' in Path(token_file).parts):
            raise ValueError('token_file must be an absolute path without traversal')
        runner_image = ins.get('runner_image')
        if not isinstance(runner_image, str) or not re.fullmatch(r'[a-z0-9.-]+(?:/[a-zA-Z0-9_.-]+)+@sha256:[a-f0-9]{64}', runner_image):
            raise ValueError('Runner image must be digest-pinned for GitHub and Forgejo')
        pools = ins.get('repositories')
        if not isinstance(pools, list) or not pools:
            raise ValueError('Each instance needs repository-specific runner pools')
        for pool in pools:
            repo = _repo(pool.get('repo')) if isinstance(pool, dict) else _repo(None)
            classes = pool.get('classes')
            if not isinstance(classes, list) or not classes:
                raise ValueError('Each repo needs at least one workflow class')
            for cls in classes:
                if not isinstance(cls, dict):
                    raise ValueError('Invalid class configuration')
                job_class = _name(cls.get('name'), 'workflow class')
                key = (ident, repo, job_class)
                if key in seen_keys:
                    raise ValueError('Duplicate instance/repo/workflow class')
                seen_keys.add(key)
                label = cls.get('label')
                if not isinstance(label, str) or not LABEL.fullmatch(label):
                    raise ValueError('Each class must have a distinct runs-on label')
                minimum = _int(cls.get('min_runners', 0), 0, 100, 'min_runners')
                maximum = _int(cls.get('max_runners'), 1, 100, 'max_runners')
                if minimum > maximum:
                    raise ValueError('min_runners exceeds max_runners')
                if provider == 'forgejo' and minimum:
                    raise ValueError('Forgejo ephemeral pools use min_runners=0 only')
                cpu = cls.get('cpu'); memory = cls.get('memory')
                _positive_cpu(cpu); _memory_mib(memory)
                runtime = cls.get('trust', 'untrusted')
                if runtime not in ('untrusted', 'trusted-release'):
                    raise ValueError('trust must be untrusted or trusted-release')
                if runtime == 'trusted-release':
                    # A malicious workflow can choose a runs-on label; labels
                    # alone never establish an authorized release principal.
                    raise ValueError('Trusted release runners require independently enforced workflow access; unsupported in this adapter')
                allocated_by_instance[ident][1] += maximum
                sets.append(RunnerSet(ident, provider, repo, job_class, label, minimum, maximum, cpu, memory, namespace, secret, version, url, runtime, runner_image, token_file))
    if sum(s.max_runners for s in sets) > global_limit:
        raise ValueError('Combined runner limits exceed global_max_runners')
    if sum(s.max_runners * _positive_cpu(s.cpu) for s in sets) > global_cpu:
        raise ValueError('Combined CPU reservations exceed global_cpu_millicores')
    if sum(s.max_runners * _memory_mib(s.memory) for s in sets) > global_mem:
        raise ValueError('Combined RAM reservations exceed global_memory_mib')
    for instance, (cap, used) in allocated_by_instance.items():
        if used > cap:
            raise ValueError(f'{instance} runner pools exceed instance max_runners')
    # Labels and ARC names cannot conflict for the same provider/instance.
    for s in sets:
        if any(other is not s and other.instance == s.instance and other.label == s.label for other in sets):
            raise ValueError('Duplicate runs-on labels in instance')
    return sets, obj


def load_policy(path: Path = DEFAULT_POLICY) -> tuple[list[RunnerSet], dict]:
    path = Path(path)
    if path.is_symlink():
        raise PermissionError('Runner policy may not be a symlink')
    if path.stat().st_size > 1024 * 1024:
        raise ValueError('Runner policy too large')
    return validate_policy(json.loads(path.read_text(encoding='utf-8')))


def arc_values(item: RunnerSet) -> dict:
    if item.provider != 'github':
        raise ValueError('ARC is only supported for GitHub pools')
    # No DIND or Docker socket. Runner jobs requiring containers need an
    # explicitly configured sandboxed runtime and separate review.
    return {
        'githubConfigUrl': f'{item.url}/{item.repo}',
        'githubConfigSecret': item.auth_secret,
        'runnerScaleSetName': item.label,
        'minRunners': item.min_runners,
        'maxRunners': item.max_runners,
        'template': {'spec': {
            'automountServiceAccountToken': False,
            'securityContext': {'runAsNonRoot': True, 'runAsUser': 1001, 'runAsGroup': 1001, 'seccompProfile': {'type': 'RuntimeDefault'}},
            'containers': [{
                'name': 'runner',
                'image': item.image,
                'command': ['/home/runner/run.sh'],
                'resources': {'requests': {'cpu': item.cpu, 'memory': item.memory}, 'limits': {'cpu': item.cpu, 'memory': item.memory}},
                'securityContext': {'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}},
            }],
        }},
    }


def plan_helm(item: RunnerSet, *, file_path: str) -> list[str]:
    return ['helm', 'upgrade', '--install', item.helm_release, ARC_CHART, '--namespace', item.namespace,
            '--version', str(item.chart_version), '--values', file_path, '--wait', '--timeout', '5m', '--atomic', '--history-max', '3']


def apply_arc(item: RunnerSet, *, approved: bool, execute=subprocess.run) -> str:
    if not approved:
        raise PermissionError('ARC deployment requires --yes')
    if item.provider != 'github':
        raise ValueError('Cannot apply ARC to Forgejo')
    # Deliberately do not install the cluster-wide ARC controller implicitly:
    # namespace RBAC, controller version and credential scope need admin review.
    import shutil
    if not shutil.which('helm') or not shutil.which('kubectl'):
        raise RuntimeError('helm and kubectl are required for an ARC apply')
    for argv in (['kubectl', 'get', 'namespace', item.namespace],
                 ['kubectl', '-n', item.namespace, 'get', 'secret', item.auth_secret]):
        chk = execute(argv, text=True, capture_output=True, timeout=30)
        if chk.returncode:
            raise RuntimeError(f'ARC preflight failed: missing namespace or secret for {item.label}')
    with tempfile.TemporaryDirectory(prefix='cooler-arc-') as td:
        path = Path(td)/'values.json'
        path.write_text(json.dumps(arc_values(item), indent=2))
        path.chmod(0o600)
        p = execute(plan_helm(item, file_path=str(path)), text=True, capture_output=True, timeout=370)
        if p.returncode:
            raise RuntimeError(f'ARC Helm apply failed for {item.label}; see Helm logs and cluster events')
    return f'ARC scale set {item.label}: updated with maxRunners={item.max_runners} in {item.namespace}'


def plan_forgejo_jobs(item: RunnerSet, jobs: list[dict], active: int, global_available: int) -> list[dict]:
    """Decide which queued jobs may have isolated ephemeral runners. No IO.

    Labels are an allowlist; jobs requesting multiple labels must match exact set.
    A separate per-instance capacity controller must enforce aggregate quota.
    """
    if item.provider != 'forgejo':
        raise ValueError('Forgejo planning requires Forgejo pool')
    remaining = min(max(0,item.max_runners-active), max(0,global_available))
    scheduled=[]
    for job in sorted(jobs, key=lambda x: int(x.get('id', 0))):
        if remaining <= 0:
            break
        if job.get('status') not in ('waiting','pending','requested'):
            continue
        labels = job.get('runs_on')
        if labels != [item.label]:
            continue
        jid = job.get('id')
        if type(jid) is not int or jid < 1:
            continue
        scheduled.append({'id':jid,'repo':item.repo,'runner_label':item.label,'instance':item.instance})
        remaining -= 1
    return scheduled


def namespace_templates(pools: list[RunnerSet], instance: str) -> list[dict]:
    """Kubernetes isolation templates for a runner instance.

    Defaults require restrictive PodSecurity and network policy enforcement.
    Concrete egress destinations must be supplied by cluster administrators;
    plain Kubernetes NetworkPolicy cannot allow by domain name.
    """
    selected=[p for p in pools if p.instance==instance]
    if not selected:
        raise ValueError('Unknown runner instance')
    ns=selected[0].namespace
    cpu=sum(p.max_runners*_positive_cpu(p.cpu) for p in selected)
    mem=sum(p.max_runners*_memory_mib(p.memory) for p in selected)
    # Small headroom for ARC listener Pod, then enforce hard total via quota.
    return [
        {'apiVersion':'v1','kind':'Namespace','metadata':{'name':ns,
         'labels':{'pod-security.kubernetes.io/enforce':'restricted',
                   'pod-security.kubernetes.io/audit':'restricted',
                   'app.kubernetes.io/managed-by':'cooler'}}},
        {'apiVersion':'v1','kind':'ResourceQuota','metadata':{'name':'cooler-runner-limits','namespace':ns},
         'spec':{'hard':{'pods':str(sum(p.max_runners for p in selected)+5),
                         'requests.cpu':str(cpu+500)+'m', 'requests.memory':str(mem+256)+'Mi',
                         'limits.cpu':str(cpu+500)+'m','limits.memory':str(mem+256)+'Mi'}}},
        {'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy',
         'metadata':{'name':'cooler-deny-inbound','namespace':ns},
         'spec':{'podSelector':{},'policyTypes':['Ingress'],'ingress':[]}},
    ]


def install_controller(*, version:str, approved:bool, execute=subprocess.run) -> str:
    if not approved:
        raise PermissionError('ARC cluster controller installation requires explicit --yes')
    if not VERSION.fullmatch(version):
        raise ValueError('Pinned controller chart version required')
    import shutil
    if not shutil.which('helm'):
        raise RuntimeError('Helm is required')
    argv=['helm','upgrade','--install','cooler-arc-controller',ARC_CONTROLLER_CHART,
          '--namespace','cooler-arc-system','--create-namespace','--version',version,
          '--set','logLevel=info','--set','logFormat=json',
          '--wait','--timeout','5m','--atomic','--history-max','3']
    proc=execute(argv,capture_output=True,text=True,timeout=370)
    if proc.returncode:
        raise RuntimeError('ARC controller Helm installation failed; check Kubernetes events')
    return f'Installed/updated GitHub ARC controller with pinned chart {version}'
