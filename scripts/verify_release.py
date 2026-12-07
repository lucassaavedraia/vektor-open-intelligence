#!/usr/bin/env python3
"""Fail-closed release verification. Does not publish, change a data home or require root.
Run in an isolated environment with the distribution's test extras installed.
Evidence is private (may include laboratory filesystem paths). No test is a license grant.
"""
import argparse, datetime as dt, hashlib, importlib.util, json, os, shutil, subprocess, sys, time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def stamp():return dt.datetime.now(dt.timezone.utc).isoformat()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True,help='New private evidence directory, outside source tree');p.add_argument('--full',action='store_true',help='Attempt SDK, direct browser, dependency audit and local MMDB checks');p.add_argument('--geo-city',type=Path);p.add_argument('--geo-country',type=Path);p.add_argument('--geo-asn',type=Path);a=p.parse_args()
    out=a.out.expanduser().resolve()
    if out.is_relative_to(ROOT) or out.exists():p.error('Choose a new evidence directory outside source tree')
    out.mkdir(mode=0o700,parents=False);os.umask(0o077)
    results=[];env={**os.environ,'PYTHONPATH':str(ROOT/'src'),'PYTHONDONTWRITEBYTECODE':'1'}
    py=sys.executable
    def note(id,status,why):
        results.append({'check_id':id,'status':status,'started_at':stamp(),'completed_at':stamp(),'duration':0,'command':None,'exit_code':None,'evidence_path':None,'limitations':why})
    def run(id,cmd,timeout=180,limitations=''):
        start=stamp();t=time.monotonic();target=out/(id+'.txt');code=None
        try:
            with target.open('w') as f:code=subprocess.run(cmd,cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=timeout).returncode
            state='PASS' if code==0 else 'FAIL'
        except (OSError,subprocess.TimeoutExpired) as exc:
            state='BLOCKED';limitations+='; '+type(exc).__name__
        results.append({'check_id':id,'status':state,'started_at':start,'completed_at':stamp(),'duration':round(time.monotonic()-t,3),'command':[str(x) for x in cmd],'exit_code':code,'evidence_path':target.name,'limitations':limitations})
        print(id,state,flush=True)
    # Manifest is not a signature or a license audit. All listed files must be present and match.
    run('manifest',[py,'-c',"from pathlib import Path;import hashlib;root=Path.cwd();lines=(root/'SHA256SUMS').read_text().splitlines();assert lines;\nfor line in lines:\n h,n=line.split('  ',1);p=root/n;assert p.resolve().is_relative_to(root) and p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==h,n\nprint(len(lines),'listed files verified')"])
    run('python-tests',[py,'-m','pytest','-q','-p','no:cacheprovider'],limitations='Source regression; not independent external penetration testing.')
    if shutil.which('node'):
        run('javascript-syntax',['node','--check','src/vektor_dashboard/web/app.js']);run('geometry',['node','scripts/test_geometry.cjs'])
    else:note('geometry','BLOCKED','Node.js not installed')
    run('runtime-http-sse',[py,'scripts/runtime_acceptance.py'],timeout=90,limitations='Short HTTP client acceptance; not direct browser or prolonged soak.')
    run('installed-dependencies',[py,'-m','pip','check'],limitations='Only current environment, not clean installation proof.')
    if a.full:
        if importlib.util.find_spec('mcp'):run('mcp-protocol',[py,'scripts/runtime_acceptance.py','--mcp'],timeout=120)
        else:note('mcp-protocol','BLOCKED','Official MCP SDK absent')
        if importlib.util.find_spec('playwright'):run('browser-http',[py,'scripts/runtime_acceptance.py','--browser'],timeout=120,limitations='Direct browser smoke; no GPU or WCAG certification.')
        else:note('browser-http','BLOCKED','Playwright absent')
        if importlib.util.find_spec('pip_audit'):run('dependency-audit',[py,'-m','pip_audit'],timeout=300)
        else:note('dependency-audit','BLOCKED','pip-audit absent; no vulnerability clearance')
        if all((a.geo_city,a.geo_country,a.geo_asn)) and importlib.util.find_spec('maxminddb'):
            # Paths are passed as CLI args, not copied or published; test lookup uses only local MMDB.
            run('mmdb-real',[py,'scripts/geo_acceptance.py','--city',str(a.geo_city),'--country',str(a.geo_country),'--asn',str(a.geo_asn)],limitations='Local public test addresses; operator-supplied licensed files, not included in distribution.')
        else:note('mmdb-real','BLOCKED','Three authorized MMDB files and maxminddb required')
    else:
        for id in ('mcp-protocol','browser-http','dependency-audit','mmdb-real'):note(id,'NOT_TESTED','Use --full in a network-enabled isolated installation; MMDB files must be supplied separately')
    # These cannot be inferred from successful local checks or self-asserted flags.
    for id,why in [('clean-install-wheel-sdist','Independent clean installation from source, wheel and sdist'),('harness-real','At least one actual harness end-to-end'),('sse-soak','At least one hour measured without losing records'),('gpu','Actual hardware WebGL certification'),('wcag','Full manual and automated accessibility review'),('i18n','Complete English/Spanish dynamic and backend UI coverage'),('compatibility','Platform certification'),('supply-chain','Complete lock, resolved SBOM, third-party notices, security review'),('privacy-license','Independent comprehensive privacy and rights review plus owner approval'),('uat','Independent end-to-end user acceptance'),('github-ci','Authorized staging CI execution'),('public-release','Explicit owner publication approval and public artifact install')]:note(id,'NOT_TESTED',why+'; requires separately reviewed evidence')
    result={'version':'4.0.0rc3','decision':'NO-GO' if any(x['status']!='PASS' for x in results) else 'GO','checks':results,'note':'Local verifier is intentionally fail-closed. External gates require separate reviewed evidence; no automatic publication.'}
    (out/'release-verification.json').write_text(json.dumps(result,indent=2)+'\n');print(result['decision'],flush=True);return 0 if result['decision']=='GO' else 1
if __name__=='__main__':raise SystemExit(main())
