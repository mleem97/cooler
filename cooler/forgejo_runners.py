# SPDX-License-Identifier: Apache-2.0
"""Experimental Forgejo per-repository ephemeral runner controller for Kubernetes.

Each waiting Forgejo job triggers at most one Kubernetes Job running an ephemeral
one-job runner with matching repo-scoped registration and runs-on label. The
controller NEVER mounts the host Docker socket or Kubernetes API token into a
runner. Only workflows that can run with host labels *inside* the isolated Pod
are supported. NetworkPolicy and PodSecurity enforcement are prerequisites.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import ssl
import subprocess
import urllib.error
import urllib.request
from .runners import RunnerSet, plan_forgejo_jobs


class StrictRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Refused HTTP redirect from Forgejo API')


def _get_json(url: str, token: str, timeout: int = 15) -> object:
    if not url.startswith('https://') or not token:
        raise ValueError('HTTPS API endpoint and token are required')
    handler = urllib.request.build_opener(StrictRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url, headers={'Authorization': 'token '+token, 'Accept':'application/json', 'User-Agent':'CoolerRunnerController/0.3'})
    with handler.open(req, timeout=timeout) as response:
        data = response.read(2*1024*1024+1)
        if len(data)>2*1024*1024:
            raise ValueError('Forgejo API response size exceeded')
        return json.loads(data)


def token_file_read(path: Path) -> str:
    import os, stat
    path=Path(path)
    if path.is_symlink():
        raise PermissionError('Token path cannot be a symbolic link')
    st=path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
        raise PermissionError('Forgejo API token file must be mode 0600 or stricter')
    if st.st_uid not in (0, os.geteuid()):
        raise PermissionError('Forgejo API token file owner mismatch')
    value=path.read_text().strip()
    if not (20 <= len(value) <= 1024) or any(c.isspace() for c in value):
        raise ValueError('Invalid Forgejo API token')
    return value


def api_path(item: RunnerSet) -> str:
    return f'{item.url}/api/v1/repos/{item.repo}/actions/runners'


def fetch_queue(item: RunnerSet, token: str, get=_get_json) -> list[dict]:
    payload = get(api_path(item) + '/jobs?status=waiting&limit=100', token)
    if not isinstance(payload, list):
        raise RuntimeError(f'Forgejo job listing unsupported by {item.url}; check /api/swagger')
    return [x for x in payload if isinstance(x,dict)]


def registration_token(item: RunnerSet, token: str, get=_get_json) -> str:
    payload=get(api_path(item) + '/registration-token', token)
    if not isinstance(payload, dict) or not isinstance(payload.get('token'), str):
        raise RuntimeError('Forgejo does not expose a repo-scoped registration token; refusing fallback to global runner')
    return payload['token']


def kjob_name(item: RunnerSet, job_id: int) -> str:
    # avoid collisions between separate repos with truncated names
    import hashlib
    digest=hashlib.sha256(f'{item.instance}/{item.repo}/{item.job_class}'.encode()).hexdigest()[:10]
    return f'cooler-fj-{digest}-{job_id}'[:63]


def _run(argv: list[str], input_data: str | None = None):
    result=subprocess.run(argv, input=input_data, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError('Kubernetes runner operation failed; check kubectl credentials and RBAC')
    return result.stdout


def existing_jobs(item: RunnerSet, run=_run) -> list[dict]:
    out=run(['kubectl','-n',item.namespace,'get','jobs','-l','app.kubernetes.io/managed-by=cooler,app.kubernetes.io/component=forgejo-ephemeral-runner','-o','json'])
    data=json.loads(out)
    if not isinstance(data, dict) or not isinstance(data.get('items'),list):
        raise RuntimeError('Invalid Kubernetes Job inventory')
    return data['items']


def _active(existing: list[dict], item: RunnerSet) -> tuple[int, set[int]]:
    active=0; seen=set()
    for job in existing:
        meta=job.get('metadata') or {}
        labels=meta.get('labels') or {}
        if labels.get('cooler.dev/instance') != item.instance or labels.get('cooler.dev/pool') != item.helm_release[:63]:
            continue
        jid=labels.get('cooler.dev/job-id')
        if isinstance(jid,str) and jid.isdecimal():
            seen.add(int(jid))
        status=job.get('status') or {}
        if not (status.get('succeeded',0) or status.get('failed',0)):
            active+=1
    return active,seen


def forgejo_job_manifest(item:RunnerSet, job_id:int, token_secret_name:str) -> dict:
    """Kubernetes Job template. Admission policy must enforce namespace boundaries."""
    labels={'app.kubernetes.io/managed-by':'cooler','app.kubernetes.io/component':'forgejo-ephemeral-runner',
            'cooler.dev/instance':item.instance,'cooler.dev/pool':item.helm_release[:63], 'cooler.dev/job-id':str(job_id)}
    script='''set -eu
umask 077
cd /work
forgejo-runner generate-config > runner.yml
forgejo-runner register --no-interactive --config runner.yml --instance "$FORGEJO_INSTANCE" --token "$REGISTRATION_TOKEN" --name "$RUNNER_NAME" --labels "$RUNNER_LABEL:host" --ephemeral
unset REGISTRATION_TOKEN
forgejo-runner one-job --config runner.yml
'''
    return {'apiVersion':'batch/v1','kind':'Job',
            'metadata':{'name': kjob_name(item,job_id),'namespace':item.namespace,'labels':labels},
            'spec':{'completions':1,'parallelism':1,'backoffLimit':0,'ttlSecondsAfterFinished':3600,
                    'activeDeadlineSeconds':3600,
                    'template':{'metadata':{'labels':labels},'spec':{'restartPolicy':'Never',
                    'automountServiceAccountToken':False,
                    'securityContext':{'runAsNonRoot':True,'runAsUser':1001,'runAsGroup':1001,'seccompProfile':{'type':'RuntimeDefault'}},
                    'containers':[{'name':'runner','image':item.image, 'imagePullPolicy':'IfNotPresent',
                      'command':['/bin/sh','-c',script],
                      'env':[{'name':'FORGEJO_INSTANCE','value':item.url},
                             {'name':'RUNNER_LABEL','value':item.label},
                             {'name':'RUNNER_NAME','value':kjob_name(item,job_id)},
                             {'name':'REGISTRATION_TOKEN','valueFrom':{'secretKeyRef':{'name':token_secret_name,'key':'registration-token'}}}],
                      'resources':{'requests':{'cpu':item.cpu,'memory':item.memory},'limits':{'cpu':item.cpu,'memory':item.memory}},
                      'securityContext':{'allowPrivilegeEscalation':False,'capabilities':{'drop':['ALL']},'readOnlyRootFilesystem':True},
                      'volumeMounts':[{'name':'work','mountPath':'/work'}]}],
                    'volumes':[{'name':'work','emptyDir':{'sizeLimit':'2Gi'}}]}}}}


def _secret(item: RunnerSet, token: str, job_id:int) -> dict:
    """Minimal repo-scoped token. Do not use global admin tokens in worker pods."""
    name=kjob_name(item,job_id)+'-auth'
    return {'apiVersion':'v1','kind':'Secret','metadata':{'name':name,'namespace':item.namespace,
           'labels':{'app.kubernetes.io/managed-by':'cooler','cooler.dev/job-id':str(job_id)}},
            'type':'Opaque','stringData':{'registration-token':token}}


def dry_plan(item: RunnerSet, token: str, *, get=_get_json, run=_run, global_available:int|None=None) -> list[dict]:
    inventory=existing_jobs(item,run=run)
    active,seen=_active(inventory,item)
    queue=fetch_queue(item,token,get=get)
    available=item.max_runners if global_available is None else global_available
    # Remove already represented tasks before applying capacity limits; otherwise
    # older active tasks can starve newer waiting tasks.
    queue = [x for x in queue if x.get('id') not in seen]
    return plan_forgejo_jobs(item,queue,active,available)


def reconcile(item: RunnerSet, token: str, *, approved:bool, get=_get_json, run=_run,
              global_available:int|None=None) -> list[str]:
    if not approved:
        raise PermissionError('Forgejo runner reconciliation requires explicit --yes')
    if item.provider!='forgejo':
        raise ValueError('Forgejo controller only supports Forgejo policies')
    # Caller must precreate namespace and configure network isolation policy.
    run(['kubectl','get','namespace',item.namespace])
    run(['kubectl','-n',item.namespace,'get','networkpolicy','cooler-deny-inbound'])
    # Explicit egress allowlist is critical: without one, untrusted CI code
    # could reach internal metadata/management networks from worker pods.
    egress=run(['kubectl','-n',item.namespace,'get','networkpolicy','cooler-egress-approved','-o','json'])
    try:
        policy=json.loads(egress)
        if 'Egress' not in policy['spec']['policyTypes'] or not policy['spec'].get('egress'):
            raise ValueError('Required egress policy does not define allowlisted destinations')
    except (TypeError,KeyError,ValueError) as err:
        raise RuntimeError('Forgejo worker egress allowlist missing or invalid; review Kubernetes NetworkPolicy') from err
    tasks=dry_plan(item,token,get=get,run=run,global_available=global_available)
    # Fail before any secret creation if API does not expose repo token.
    registration=registration_token(item,token,get=get) if tasks else ''
    result=[]
    for task in tasks:
        jid=task['id']
        secret=_secret(item,registration,jid)
        # stdin, not command line; never return stdout containing credential.
        run(['kubectl','apply','-f','-'],json.dumps(secret))
        job=forgejo_job_manifest(item,jid,secret['metadata']['name'])
        try:
            run(['kubectl','apply','-f','-'],json.dumps(job))
        except Exception:
            # Unused per-job registration secrets must not be left behind.
            try:run(['kubectl','-n',item.namespace,'delete','secret',secret['metadata']['name'],'--ignore-not-found=true'])
            except Exception:pass
            raise
        result.append(f'created ephemeral runner Job {job["metadata"]["name"]} for queued task {jid}')
    return result
