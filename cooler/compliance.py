# SPDX-License-Identifier: Apache-2.0
"""Evidence reports; explicitly not a statement of CIS or OWASP certification."""
from __future__ import annotations

from datetime import datetime,timezone
import json
from .audit import host_audit
from .security import inspect_kernel

# Mappings are broad subject-level tags, NOT invented formal benchmark clause IDs.
# Full CIS Benchmark text requires authorized licensed reference and validation.
TAGS={
 'ssh.': 'CIS Linux: SSH access controls',
 'docker.': 'CIS Docker: daemon and container isolation',
 'firewall.': 'CIS Linux: host firewall',
 'service.': 'CIS Controls v8.1: continuous monitoring',
 'coolify.': 'CIS Linux: file permissions',
 'host.': 'CIS Controls v8.1: inventory',
}


def report() -> dict:
    findings=host_audit()
    controls=[{'id':f.id,'status':f.result,'evidence':f.summary,
               'control_family':next((tag for pre,tag in TAGS.items() if f.id.startswith(pre)),'Operations')}
              for f in findings]
    for key in inspect_kernel():
        controls.append({'id':'kernel.'+key['id'],'status':key['result'],
                         'evidence':f"observed={key['actual']}, target={key['target']}",
                         'control_family':'CIS Linux: sysctl baseline'})
    controls.append({'id':'owasp.asvs5.application','status':'not-assessed','evidence':'Application-level ASVS verification requires service-specific tests','control_family':'OWASP ASVS 5.0.0 L2/L3'})
    return {'schema':1,'generated_at':datetime.now(timezone.utc).isoformat(),
            'certified':False,'benchmark_version':'site-specific evaluation required',
            'controls':controls,
            'summary':{v:sum(1 for c in controls if c['status']==v) for v in ('pass','warn','fail','info','unknown','not-assessed')}}


def register(sub):
    p=sub.add_parser('compliance',help='Export evidence and gaps (not a certification)')
    x=p.add_subparsers(dest='compliance_cmd',required=True)
    x.add_parser('report')


def execute(args):
    return json.dumps(report(),indent=2)
