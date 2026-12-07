"""Explicit local administration; never modifies input logs or firewall."""
import argparse, getpass, hashlib, json, os, secrets, sqlite3, sys
from pathlib import Path
from . import __version__
from .settings import Config, Settings, root_dir, read_config, private_read
from .security import hash_password
from .credentials import Credentials, ROLES, SCOPES, token_path
from .lifecycle import instance_lock, backup_index, restore_index, backup_home, recover_home, managed_instance, stop_managed
from .ingest import safe_open, SourceUnavailable
from .connectors import SecurityConnector

def write_new(path,text):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(text+'\n')

def main(argv=None):
    p=argparse.ArgumentParser(prog='vektor',description='VEKTOR Open Intelligence | observation only')
    p.add_argument('--home',type=Path,default=root_dir())
    sub=p.add_subparsers(dest='command',required=True)
    init=sub.add_parser('init'); init.add_argument('--demo',action='store_true'); init.add_argument('--port',type=int,default=8894); init.add_argument('--config',type=Path); init.add_argument('--password-stdin',action='store_true',help='Read password from stdin, never argv')
    for cmd in ('version','doctor','start','status','config-validate','sources','geoip-status','geoip-configure','mcp-serve','mcp-doctor','integrate','backup','restore','auth-token','auth-token-revoke','auth-tokens','auth-user-set','auth-user-disable','auth-users','audit','stop','retention','backup-home','recover-home','service-unit'):
        x=sub.add_parser(cmd)
        if cmd=='integrate':x.add_argument('harness',nargs='?',default='generic')
        if cmd in ('integrate','mcp-serve','mcp-doctor'):x.add_argument('--token-name',default='default')
        if cmd=='auth-token':
            x.add_argument('--name',default='default');x.add_argument('--scope',choices=SCOPES,default='investigate');x.add_argument('--days',type=int,default=30)
        if cmd in ('auth-token-revoke','auth-user-disable'):x.add_argument('name')
        if cmd=='auth-user-set':
            x.add_argument('name');x.add_argument('--role',choices=ROLES,required=True);x.add_argument('--password-stdin',action='store_true')
        if cmd=='restore':
            x.add_argument('source',type=Path);x.add_argument('--sha256',required=True);x.add_argument('--yes',action='store_true')
        if cmd in ('backup','backup-home'):x.add_argument('destination',type=Path)
        if cmd=='recover-home':
            x.add_argument('source',type=Path);x.add_argument('--yes',action='store_true');x.add_argument('--port',type=int)
        if cmd=='retention':
            x.add_argument('--before',required=True);x.add_argument('--apply',action='store_true');x.add_argument('--yes',action='store_true')
        if cmd=='geoip-configure':
            for key in ('city','country','asn'):x.add_argument('--'+key,type=Path)
            x.add_argument('--disable',action='store_true')
    a=p.parse_args(argv); root=a.home.expanduser().resolve()
    try:
        if a.command=='version': print(__version__); return 0
        if a.command=='init':
            c=Config.model_validate_json(a.config.read_bytes()) if a.config else Config(mode='demo' if a.demo else 'live',port=a.port)
            if a.config and a.demo: raise ValueError('Choose config or demo')
            root.mkdir(mode=0o700,parents=True,exist_ok=True)
            if root.is_symlink() or (os.name!='nt' and root.stat().st_mode & 0o077): raise ValueError('Use a private directory (0700)')
            if any(root.iterdir()): raise ValueError('Initialize an empty directory; existing files are never overwritten')
            # Resolve relative paths against configuration origin, not the install cwd.
            if a.config:
                for s in c.sources: s.path=str((a.config.resolve().parent/Path(s.path).expanduser()).absolute())
                c.geoip={k:str((a.config.resolve().parent/Path(v).expanduser()).absolute()) for k,v in c.geoip.items()}
            pw=sys.stdin.readline().rstrip('\r\n') if a.password_stdin else getpass.getpass('New password (12+ characters): ')
            if not a.password_stdin and pw!=getpass.getpass('Confirm password: '): raise ValueError('Passwords differ')
            if len(pw)>512: raise ValueError('Password too long')
            hashed=hash_password(pw)
            write_new(root/'password.hash',hashed); write_new(root/'config.json',c.model_dump_json(indent=2))
            print('Initialized private configuration. Run doctor, then start.'); return 0
        if a.command=='recover-home':
            if not a.yes:raise ValueError('Explicit --yes required; choose a new home')
            recover_home(a.source,root,port=a.port);print('Recovered into new home; tokens revoked. Review port and sources before start.');return 0
        cfg=Settings.from_root(root)
        if a.command=='start':
            if not cfg.password_hash: raise ValueError('Initialize authentication first')
            # No raw proxy headers, no access logs with sensitive query values.
            os.umask(0o077)
            from .api import create_app
            import uvicorn
            with managed_instance(root):
                uvicorn.run(create_app(cfg),host='127.0.0.1',port=cfg.port,workers=1,access_log=False,proxy_headers=False)
            return 0
        if a.command.startswith('auth-') or a.command=='audit':
            auth=Credentials(root)
            if a.command=='auth-token':
                if cfg.mode!='live':raise ValueError('MCP token only for LIVE configuration')
                auth.issue(a.name,a.scope,a.days);print('Private read-only credential created.');return 0
            if a.command=='auth-token-revoke':auth.revoke(a.name);print('Revoked.');return 0
            if a.command=='auth-tokens':print(json.dumps(auth.tokens(),indent=2));return 0
            if a.command=='auth-users':print(json.dumps(auth.users(),indent=2));return 0
            if a.command=='auth-user-disable':auth.user_disable(a.name);return 0
            if a.command=='auth-user-set':
                pw=sys.stdin.readline().rstrip('\r\n') if a.password_stdin else getpass.getpass('New password: ')
                if len(pw)>512 or (not a.password_stdin and pw!=getpass.getpass('Confirm password: ')):raise ValueError('Invalid password')
                auth.user_set(a.name,pw,a.role);return 0
            if a.command=='audit':
                with auth.connect() as db:print(json.dumps([dict(r) for r in db.execute('SELECT * FROM audit ORDER BY seq DESC LIMIT 100')],indent=2))
                return 0
        if a.command=='integrate':
            if a.harness not in ('generic','openclaw','hermes','codex','claude-code','cursor','opencode','gemini','cline'): raise ValueError('Unknown harness')
            token_path(root,a.token_name)
            args=['-m','vektor_dashboard','--home',str(root),'mcp-serve','--token-name',a.token_name]
            launch={'command':sys.executable,'args':args}
            result={'harness':a.harness,'status':'NOT TESTED','transport':'stdio',**launch}
            if a.harness=='codex':result['config_toml']='[mcp_servers.vektor]\ncommand = '+json.dumps(sys.executable)+'\nargs = '+json.dumps(args)
            if a.harness in ('claude-code','cursor'):result['config_json']={'mcpServers':{'vektor':launch}}
            print(json.dumps(result,indent=2));return 0
        if a.command=='mcp-serve':
            from .mcp_server import serve
            serve(root,cfg,a.token_name);return 0
        if a.command=='mcp-doctor':
            import importlib.util
            token=private_read(token_path(root,a.token_name));d={'sdk_available':bool(importlib.util.find_spec('mcp')),'token_active':bool(Credentials(root).token(token))};print(json.dumps(d));return 0 if all(d.values()) else 1
        if a.command=='service-unit':
            if sys.platform!='linux':raise ValueError('systemd unit generation requires Linux')
            def quote(x):
                if any(ord(c)<32 for c in x):raise ValueError('Invalid service argument')
                return '"'+x.replace('\\','\\\\').replace('"','\\"').replace('%','%%').replace('$','$$')+'"'
            command=' '.join(quote(x) for x in (sys.executable,'-m','vektor_dashboard','--home',str(root),'start'))
            print('[Unit]\nDescription=VEKTOR Open Intelligence (user instance)\n[Service]\nType=simple\nExecStart='+command+'\nUMask=0077\nNoNewPrivileges=true\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=30\n[Install]\nWantedBy=default.target')
            return 0
        if a.command=='stop':
            print(json.dumps({'signal_sent':stop_managed(root)}));return 0
        if a.command=='backup-home':
            print(json.dumps({'files':backup_home(root,a.destination),'tokens':'revoked in copy'}));return 0
        if a.command=='retention':
            from .store import EventStore
            if a.apply and not a.yes:raise ValueError('Explicit --apply --yes required')
            if not cfg.index_path.is_file():raise ValueError('Index unavailable')
            with instance_lock(root):
                result=EventStore(cfg.index_path).retention(a.before,apply=a.apply)
                if a.apply:
                    auth=Credentials(root)
                    with auth.connect() as db:auth.audit(db,'retention_applied','local')
            print(json.dumps(result));return 0
        if a.command=='backup':
            digest=backup_index(cfg.index_path,a.destination.absolute());print(json.dumps({'sha256':digest,'kind':'event-index-only'}));return 0
        if a.command=='restore':
            if not a.yes:raise ValueError('Explicit --yes required; stop this instance first')
            with instance_lock(root):
                previous=restore_index(a.source,cfg.index_path,a.sha256)
            print(json.dumps({'restored':True,'previous_backup':str(previous) if previous else None}));return 0
        if a.command=='status':
            from http.client import HTTPConnection, HTTPException
            conn=HTTPConnection('127.0.0.1',cfg.port,timeout=3)
            try:
                conn.request('GET','/api/vektor/v1/auth/session')
                resp=conn.getresponse()
                if resp.status!=200: raise ValueError('Unexpected HTTP status')
                raw=resp.read(65537)
                if len(raw)>65536: raise ValueError('Status response exceeds limit')
                data=json.loads(raw)
                if not isinstance(data,dict): raise ValueError('Invalid status response')
                print(raw.decode());return 0
            except HTTPException as exc:
                raise ValueError('Invalid local HTTP response') from exc
            finally:
                conn.close()
        if a.command=='geoip-configure':
            from .geo import Resolver
            import tempfile
            with instance_lock(root):
                c=read_config(root)
                if c.mode!='live':raise ValueError('GeoIP is not configurable in demo')
                supplied={k:str(getattr(a,k).expanduser().resolve()) for k in ('city','country','asn') if getattr(a,k)}
                if a.disable and supplied or not a.disable and not supplied:raise ValueError('Supply bases or --disable')
                if supplied:
                    candidate={**c.geoip,**supplied};r=Resolver('live',candidate)
                    try:
                        if set(r.readers)!=set(candidate):raise ValueError('One or more MMDB files could not be opened')
                    finally:r.close()
                    c.geoip=candidate
                else:c.geoip={}
                fd,tmp=tempfile.mkstemp(prefix='.config-',dir=root)
                try:
                    with os.fdopen(fd,'w') as f:f.write(c.model_dump_json(indent=2)+'\n');f.flush();os.fsync(f.fileno())
                    os.replace(tmp,root/'config.json')
                finally:Path(tmp).unlink(missing_ok=True)
            print('GeoIP configuration saved. Start this instance to apply.');return 0
        if a.command=='geoip-status':
            from .geo import Resolver
            r=Resolver(cfg.mode,cfg.geo_paths); print(json.dumps({'available':r.available,'warnings':r.errors,'builds':r.builds}));r.close();return 0
        checks=[]
        for s in cfg.sources:
            try:
                SecurityConnector(s)
                with safe_open(s.path): pass
                ok=True
            except (SourceUnavailable,ValueError,ImportError):ok=False
            checks.append({'id':s.id,'type':s.type,'status':'PASS' if ok else 'FAIL'})
        if a.command=='sources':print(json.dumps(checks));return 0 if all(x['status']=='PASS' for x in checks) else 1
        if a.command=='config-validate':print('Configuration valid');return 0
        print(json.dumps({'configuration':'PASS','authentication':'PASS' if cfg.password_hash else 'FAIL','sources':checks,'source_configuration':'PASS' if checks or cfg.mode=='demo' else 'WARN','response_mode':'observe','mode':cfg.mode,'platform':sys.platform,'mcp_sdk':bool(__import__('importlib.util',fromlist=['find_spec']).find_spec('mcp')),'geoip_sdk':bool(__import__('importlib.util',fromlist=['find_spec']).find_spec('maxminddb'))},indent=2));return 0 if cfg.password_hash and all(x['status']=='PASS' for x in checks) else 1
    except (ValueError,OSError,ImportError,sqlite3.Error) as exc:
        print(f'VEKTOR: {type(exc).__name__}: operation failed; check configuration, permissions and dependencies.',file=sys.stderr);return 1
if __name__=='__main__': raise SystemExit(main())
