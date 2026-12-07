"""Observed core dependency inventory; not a lockfile, license or vulnerability audit."""
import json, importlib.metadata as m
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from pathlib import Path
root=Path(__file__).resolve().parents[1]
pending=['fastapi','uvicorn','pydantic','platformdirs'];observed={}
while pending:
    name=canonicalize_name(pending.pop())
    if name in observed:continue
    dist=m.distribution(name);md=dist.metadata
    observed[name]={'type':'library','name':name,'version':dist.version,'purl':f'pkg:pypi/{name}@{dist.version}','properties':[{'name':'vektor:metadata-license','value':md.get('License-Expression') or md.get('License') or 'UNKNOWN'}]}
    for raw in dist.requires or []:
        r=Requirement(raw)
        if not r.marker or r.marker.evaluate({'extra':''}):pending.append(r.name)
obj={'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'metadata':{'component':{'type':'application','name':'vektor-security','version':'4.0.0rc4'},'properties':[{'name':'vektor:scope','value':'Observed core Linux environment only; optional MCP/GeoIP and build/dev dependencies omitted; not a resolved lock or complete release SBOM'}]},'components':list(sorted(observed.values(),key=lambda x:x['name']))}
(root/'docs/evidence/sbom-observed-core.cdx.json').write_text(json.dumps(obj,indent=2)+'\n')
(root/'requirements-core-tested.txt').write_text('# Observed core Linux dependency versions; no hashes; not a universal lock.\n'+'\n'.join(f'{x["name"]}=={x["version"]}' for x in obj['components'])+'\n')
