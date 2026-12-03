#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic minimal CycloneDX 1.6 source BOM for stdlib-only Cooler.

This source inventory does not include host OS, container runtime, remotely
installed OCI images, or dependencies downloaded by the beta installers.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


def produce(root:Path) -> dict:
    version=(root/'VERSION').read_text().strip()
    sources=sorted([*root.joinpath('cooler').rglob('*.py'),*root.joinpath('scripts').glob('*.py')],key=lambda x:x.as_posix())
    components=[]
    for path in sources:
        rel=path.relative_to(root).as_posix()
        components.append({'type':'file','name':rel,'bom-ref':'file:'+rel,
                           'hashes':[{'alg':'SHA-256','content':hashlib.sha256(path.read_bytes()).hexdigest()}]})
    return {'bomFormat':'CycloneDX','specVersion':'1.6','version':1,
            'metadata':{'component':{'type':'application','name':'cooler-maintenance','version':version,
                         'licenses':[{'license':{'id':'Apache-2.0'}}]}},
            'components':components}


def emit(root:Path,dest:Path) -> Path:
    version=(root/'VERSION').read_text().strip()
    target=dest/f'cooler-v{version}.sbom.json'
    target.write_text(json.dumps(produce(root),indent=2,sort_keys=True)+'\n')
    return target

if __name__=='__main__':
    from pathlib import Path
    emit(Path(__file__).resolve().parents[1],Path(__file__).resolve().parents[1]/'dist')
