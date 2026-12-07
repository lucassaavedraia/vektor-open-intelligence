from __future__ import annotations
import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from fastapi import FastAPI, APIRouter, Depends, HTTPException, Request, Response, Query, Cookie
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from . import __version__
from .fixtures import seed_demo
from .ingest import KINDS
from .security import SessionManager, verify_password
from .settings import Settings
from .sources import read_logs, read_state, realtime_policy, systemd_read
from .store import EventStore, now_utc, _meta
from .connectors import RULES
from .security import Session
from .geo import GeoStore, Resolver
from .stream import LiveJournal

PREFIX = '/api/vektor/v1'
MAX_DAYS = 90

class LoginRequest(BaseModel):
    password: str = Field(min_length=1,max_length=512)
    username: str = Field(default="admin",min_length=1,max_length=64)


def parse_filters(from_: str | None, to: str | None, tz: str):
    try: z=ZoneInfo(tz)
    except (ZoneInfoNotFoundError,ValueError): raise HTTPException(400,'Invalid timezone')
    current = (datetime.now(timezone.utc) + timedelta(minutes=1)).replace(second=0, microsecond=0)
    try:
        a = datetime.fromisoformat(from_.replace('Z','+00:00')) if from_ else current - timedelta(days=7)
        b = datetime.fromisoformat(to.replace('Z','+00:00')) if to else current
        if a.tzinfo is None or b.tzinfo is None or a >= b or (b-a) > timedelta(days=MAX_DAYS) or b > current + timedelta(days=1):
            raise ValueError('Rango inválido')
        return a.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z'), b.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z'), z
    except (ValueError,OverflowError) as exc:
        raise HTTPException(400, detail='Fechas inválidas: ISO 8601 con zona; [from,to), máximo 90 días') from exc


def validate_ip(ip):
    if not ip:
        return None
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError as exc:
        raise HTTPException(400, detail='IP no válida') from exc


def package(data, settings:Settings, warnings=None, available=True, stale=False, source_name=None):
    return {'ok':True,'observed_at':now_utc(),'source':{'name':source_name or ('synthetic_demo_index' if settings.mode=='demo' else 'local_event_index'),
      'available':available,'stale':stale,'mode':settings.mode},'warnings':warnings or [],'data':data}


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    @asynccontextmanager
    async def lifespan(app):
        start_collector()
        try: yield
        finally: shutdown_collector()
    app = FastAPI(lifespan=lifespan,title='VEKTOR Command Center (read-only)', version=__version__,
      description='API privada de observabilidad. El índice SQLite es propio; nunca escribe en VEKTOR.',
      docs_url=None, redoc_url=None, openapi_url=None)
    if cfg.universal: app.add_middleware(TrustedHostMiddleware,allowed_hosts=['127.0.0.1','localhost','[::1]'])
    from .credentials import Credentials
    credentials = Credentials(cfg.index_path.parent) if cfg.universal else None
    sessions = SessionManager(credentials.session_valid if credentials else None)
    store = EventStore(cfg.index_path)
    geo = GeoStore(store,cfg.mode,Resolver(cfg.mode,cfg.geo_paths),cfg.targets)
    app.state.geo = geo
    journal = LiveJournal(store,geo,cfg.replay_max_events)
    app.state.journal = journal
    tick_lock = threading.Lock()
    tick = {'last':0.0, 'sync':None}
    app.state.settings = cfg
    app.state.store = store

    if cfg.mode == 'demo':
        seed_demo(cfg)

    @app.middleware('http')
    async def security_headers(request:Request, call_next):
        if cfg.universal and request.method not in ('GET','HEAD','OPTIONS'):
            origin=request.headers.get('origin')
            expected=f'{request.url.scheme}://{request.headers.get("host", "")}'
            if origin and origin!=expected:
                return JSONResponse({'ok':False,'error':{'code':'FORBIDDEN','message':'Origin rejected'}},status_code=403)
        response = await call_next(request)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Content-Security-Policy'] = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request, exc:HTTPException):
        return JSONResponse({'ok':False,'observed_at':now_utc(),
           'error':{'code':{400:'INVALID_ARGUMENT',401:'UNAUTHENTICATED',403:'FORBIDDEN',503:'SOURCE_UNAVAILABLE',429:'RATE_LIMITED'}.get(exc.status_code,'REQUEST_FAILED'),
                    'message':str(exc.detail)}},status_code=exc.status_code)

    # Deny by default for low-privilege roles; raw records are analyst-only.
    summary_routes={'/health','/overview','/categories','/series','/quality','/geo/status','/stream/status','/targets','/detection-rules','/auth/logout'}
    def require_session(request:Request):
        auth=request.headers.get('Authorization','')
        if auth:
            scope=credentials.token(auth[7:]) if credentials and auth.startswith('Bearer ') else None
            if not credentials and cfg.token_hash and auth.startswith('Bearer ') and hmac.compare_digest(hashlib.sha256(auth[7:].encode()).hexdigest(),cfg.token_hash): scope='investigate'
            if not scope: raise HTTPException(401,'Invalid or expired credential')
            s=Session('analyst' if scope=='investigate' else 'viewer',time.time()+60,'')
        else:
            s = sessions.get(request.cookies.get('vektor4_session'))
        if not s: raise HTTPException(401,detail='Inicia sesión para consultar VEKTOR')
        if cfg.universal and s.role=='viewer' and request.url.path.removeprefix(PREFIX) not in summary_routes:
            raise HTTPException(403,'Insufficient scope')
        return s

    def require_operator(s=Depends(require_session)):
        if s.role not in ('operator','administrator'):
            raise HTTPException(403,detail='Permiso de operador requerido')
        return s

    source_status={}
    def sync_sources():
        results=[]
        for spec in cfg.sources:
            r=store.ingest(spec.path, max_lines=5000, spec=spec)
            source_status[spec.id]={k:v for k,v in r.items() if k not in ('path',)}
            results.append(r)
        result={'available':any(r['available'] for r in results),'complete':bool(results) and all(r['complete'] for r in results),'inserted':sum(r['inserted'] for r in results)}
        allmeta=store.meta()
        with store.connect() as db:
            for k,v in [('available',str(result['available']).lower()),('complete',str(result['complete']).lower()),('sync_at',now_utc()),('invalid',sum(int(allmeta.get('source:'+spec.id+':invalid',0)) for spec in cfg.sources)),('offset',sum(r.get('offset',0) for r in results)),('size_at_sync',sum(r.get('size',0) for r in results))]: _meta(db,k,v)
        return result
    def streaming_enabled(): return cfg.universal or os.getenv('VEKTOR_STREAM_COLLECTOR')=='true'
    def ensure_sync():
        if cfg.mode == 'disabled':
            raise HTTPException(503,detail='Configure VEKTOR_MODE=demo o live')
        with tick_lock:
            if time.monotonic()-tick['last'] >= (2 if cfg.mode=='live' and streaming_enabled() else 10) or tick['sync'] is None:
                tick['sync'] = sync_sources() if cfg.universal and cfg.mode=='live' else store.ingest(cfg.events_path,max_lines=50_000)
                tick['last'] = time.monotonic()
            sync = tick['sync']
        if not sync['available']:
            raise HTTPException(503,detail='No configured source available; configure a source or check read permissions')
        return sync

    # Collector runs even without a browser, in the isolated dashboard service.
    stop_collector = threading.Event()
    collector = None
    def collect():
        last_geo=0.0
        while not stop_collector.is_set():
            try:
                sync=ensure_sync()
                journal.collector_observed_at=now_utc()
                journal.collector_error=None
                if sync.get('inserted') or time.monotonic()-last_geo>=30:
                    if geo.enrich(1000): journal.enriched_at=now_utc()
                    last_geo=time.monotonic()
            except Exception:
                # Never disclose raw paths or payloads.
                journal.collector_error="COLLECTOR_DEGRADED"
            stop_collector.wait(2)
    def start_collector():
        nonlocal collector
        if cfg.mode=='live' and streaming_enabled():
            stop_collector.clear()
            collector=threading.Thread(target=collect,daemon=True,name='vektor-collector')
            collector.start()
    def shutdown_collector():
        stop_collector.set()
        if collector: collector.join(timeout=12)
        if (not collector or not collector.is_alive()) and geo.lock.acquire(timeout=5):
            try: geo.resolver.close()
            finally: geo.lock.release()

    def warnings_for(sync):
        msgs = []
        if cfg.mode == 'demo': msgs.append('DEMO SINTÉTICA — sin conexión a producción')
        if not sync.get('complete'): msgs.append('Índice parcialmente sincronizado; el resultado podría ser incompleto')
        m = store.meta()
        if m.get('retention_cutoff'): msgs.append('Historical retention cutoff (UTC): '+m['retention_cutoff'])
        if int(m.get('invalid','0')): msgs.append('Se detectaron líneas JSONL inválidas, ver Calidad de datos')
        msgs.append('Observations are not unique attacks or confirmed firewall rules')
        if cfg.universal and not cfg.sources and cfg.mode=='live': msgs.append('No source configured: configure using CLI')
        if cfg.universal and any(not x.get('available') for x in source_status.values()): msgs.append('Some sources unavailable: partial data')
        return msgs

    router = APIRouter(prefix=PREFIX)

    @router.get('/auth/session', tags=['auth'])
    def session_info(request:Request):
        s = sessions.get(request.cookies.get('vektor4_session'))
        return {'authenticated':bool(s), 'role':s.role if s else None, 'csrf':s.csrf if s else None,
                'mode':cfg.mode, 'configured':bool(cfg.password_hash)}

    @router.post('/auth/login', tags=['auth'])
    def login(body: LoginRequest, request:Request, response:Response):
        peer = request.client.host if request.client else 'unknown'
        if not sessions.may_try(peer):
            raise HTTPException(429,'Demasiados intentos; inténtalo después')
        identity=credentials.login(body.username,body.password) if credentials else ((cfg.role,0) if cfg.password_hash and verify_password(body.password,cfg.password_hash) else None)
        if not identity:
            sessions.failed(peer)
            raise HTTPException(401,'Credenciales incorrectas o no configuradas')
        sessions.succeeded(peer)
        sessions.revoke(request.cookies.get('vektor4_session'))
        token, session = sessions.create(identity[0],body.username,identity[1])
        response.set_cookie('vektor4_session',token,max_age=8*3600,httponly=True,secure=cfg.cookie_secure,samesite='strict',path='/')
        return {'ok':True,'role':session.role,'csrf':session.csrf}

    @router.post('/auth/logout', tags=['auth'])
    def logout(request:Request,response:Response,s=Depends(require_session)):
        if not s.csrf or not hmac.compare_digest(request.headers.get('X-VEKTOR-CSRF',''),s.csrf):
            raise HTTPException(403,'CSRF inválido')
        sessions.revoke(request.cookies.get('vektor4_session'))
        response.delete_cookie('vektor4_session',path='/')
        return {'ok':True}

    @router.get('/health', tags=['observability'])
    def health(s=Depends(require_session)):
        if cfg.mode == 'disabled':
            raise HTTPException(503, 'Modo sin configurar')
        sync = ensure_sync()
        m = store.meta()
        logs = read_logs(cfg.log_path,5)
        service = {'available':True,'status':'active' if collector and collector.is_alive() else 'unknown','substate':'dashboard collector (not a detector)','uptime_seconds':None} if cfg.universal else systemd_read('vektor.service',cfg.allow_systemd)
        return package({'api':'online','version':__version__,'index':{'complete':sync.get('complete'),'offset_bytes':int(m.get('offset',0)),
           'source_bytes':int(m.get('size_at_sync',0)),'invalid_rows':int(m.get('invalid',0)),'partial_bytes':int(m.get('partial_bytes',0)),
           'rows_indexed':store.overall(),'last_sync':m.get('sync_at')},
           'daemon':service,'logs':{'available':logs['available'],'last_cycle_inferred':logs['last_cycle'],
           'last_success_inferred':logs['last_success']}},cfg,warnings_for(sync),source_name='local_sources_and_systemd')

    @router.get('/overview', tags=['analytics'])
    def overview(from_:str|None=Query(None,alias='from'),to:str|None=None,tz:str='UTC',s=Depends(require_session)):
        start,end,_ = parse_filters(from_,to,tz)
        sync = ensure_sync()
        a = datetime.fromisoformat(start.replace('Z','+00:00'))
        b = datetime.fromisoformat(end.replace('Z','+00:00'))
        prev_start = (a-(b-a)).isoformat(timespec='microseconds').replace('+00:00','Z')
        current = store.totals(start,end)
        previous = store.totals(prev_start,start)
        state = read_state(cfg.state_path)
        logs = read_logs(cfg.log_path,50)
        service = {'available':True,'status':'active' if collector and collector.is_alive() else 'unknown','substate':'dashboard collector (not a detector)','uptime_seconds':None} if cfg.universal else systemd_read('vektor.service',cfg.allow_systemd)
        scan_age = None
        if logs['last_cycle']:
            try:
                scan_age = max(0, int((datetime.now(timezone.utc)-datetime.fromisoformat(logs['last_cycle'].replace('Z','+00:00'))).total_seconds()))
            except ValueError:
                pass
        scan_quality = ('unknown' if scan_age is None else 'stale' if scan_age > 360
                        else 'degraded' if not logs['last_success'] or logs['last_success'] < logs['last_cycle']
                        else 'recent')
        warnings = warnings_for(sync)
        if scan_quality in ('stale','degraded'):
            warnings.append('Ciclos del sentinel: '+('último registro antiguo' if scan_quality=='stale' else 'fallo posterior al último éxito registrado'))
        if not state['available']: warnings.append('Inventario state.json no disponible')
        if not logs['available']: warnings.append('Log no disponible; ciclo reciente desconocido')
        return package({'range':{'from':start,'to':end,'tz':tz},'period':current,'previous_equal_period':previous,
            'historical_inventory_ips':len(state['ips']) if state['available'] else None,
            'historical_inventory_available':state['available'],'state_last_changed_at':state['state_last_changed_at'],
            'last_cycle_inferred_at':logs['last_cycle'],'last_success_inferred_at':logs['last_success'],
            'scan_quality':{'status':scan_quality,'age_seconds':scan_age,'threshold_seconds':360,'basis':'inferred_from_local_log'},
            'uptime':{'active_since_local':service.get('active_since_local') if service['available'] else None,
                      'seconds':service.get('uptime_seconds') if service['available'] else None,
                      'source':'systemd' if service['available'] else 'unavailable'},
            'service':service, 'top_ips':[] if cfg.universal and s.role=='viewer' else store.top_ips(start,end,6)},cfg,warnings,source_name='local_event_index_state_log_systemd')

    def validate_scope(source_id,target_id):
        if cfg.universal and ((source_id and source_id not in {s.id for s in cfg.sources}) or (target_id and target_id not in {t['id'] for t in cfg.targets})): raise HTTPException(400,'Unknown source or target')

    @router.get('/events', tags=['events'])
    def events(from_:str|None=Query(None,alias='from'),to:str|None=None,tz:str='UTC',
               ip:str|None=None,kind:str|None=None,limit:int=Query(25,ge=1,le=200),cursor:str|None=None,source_id:str|None=None,target_id:str|None=None,s=Depends(require_session)):
        start,end,_=parse_filters(from_,to,tz)
        validate_scope(source_id,target_id)
        ip=validate_ip(ip)
        if kind and kind not in KINDS:raise HTTPException(400,'Categoría desconocida')
        sync=ensure_sync()
        try: data=store.events(start,end,ip,kind,limit,cursor,source_id,target_id)
        except (ValueError,KeyError,TypeError) as exc:raise HTTPException(400,'Cursor inválido u obsoleto') from exc
        return package(data,cfg,warnings_for(sync))

    @router.get('/blocked-ips', tags=['inventory'])
    def blocked_ips(q:str=Query('',max_length=45),limit:int=Query(25,ge=1,le=200),cursor:str|None=None,s=Depends(require_session)):
        sync=ensure_sync(); state=read_state(cfg.state_path)
        if not state['available']:
            raise HTTPException(503,'Inventario histórico no disponible')
        ips=sorted(ip for ip in state['ips'] if q.lower() in ip.lower())
        generation=hashlib.sha256('\n'.join(ips).encode()).hexdigest()[:24]
        offset=0
        if cursor:
            try:
                c=store._decode(cursor)
                if c.get('kind')!='ips' or c.get('gen')!=generation or c.get('q')!=q:
                    raise ValueError()
                offset=int(c['off'])
                if offset<0 or offset>len(ips):raise ValueError()
            except (ValueError,TypeError,KeyError) as exc:
                raise HTTPException(400,'Cursor de inventario inválido') from exc
        stats=store.ip_stats()
        selected=ips[offset:offset+limit]
        items=[{'ip':ip,'operations_indexed':stats.get(ip,{}).get('operations'),
             'first_seen_indexed_at':stats.get(ip,{}).get('first_seen'),
             'last_seen_indexed_at':stats.get(ip,{}).get('last_seen'),
             'firewall_reconciled':False} for ip in selected]
        more=offset+limit<len(ips)
        return package({'items':items,'total_matching':len(ips),'total_inventory':len(state['ips']),
           'next_cursor':store._cursor({'kind':'ips','gen':generation,'q':q,'off':offset+limit}) if more else None,
           'disclaimer':'Inventario local histórico, no firewall actual'},cfg,warnings_for(sync),source_name='state_snapshot_and_event_index')

    @router.get('/series', tags=['analytics'])
    def series(from_:str|None=Query(None,alias='from'),to:str|None=None,tz:str='UTC',bucket:str='day',s=Depends(require_session)):
        if bucket not in ('hour','day'):raise HTTPException(400,'bucket debe ser hour o day')
        start,end,_=parse_filters(from_,to,tz)
        sync=ensure_sync()
        return package({'items':store.series(start,end,tz,bucket),'bucket':bucket,'tz':tz,
             'note':'Cardinalidad IP por bucket; no sumar para obtener IPs únicas globales'},cfg,warnings_for(sync))

    @router.get('/categories', tags=['analytics'])
    def categories(from_:str|None=Query(None,alias='from'),to:str|None=None,tz:str='UTC',s=Depends(require_session)):
        start,end,_=parse_filters(from_,to,tz)
        sync=ensure_sync()
        return package({'items':store.categories(start,end),
          'note':'Un evento puede pertenecer a varias categorías; suma no aditiva'},cfg,warnings_for(sync))

    @router.get('/services', tags=['operations'])
    def services(s=Depends(require_session)):
        logs=read_logs(cfg.log_path,30)
        return package({'units':{unit:systemd_read(unit,cfg.allow_systemd) for unit in
                      ('vektor.service','vektor-daily-report.timer','vektor-hourly-report.timer','vektor-daily-report.service')},
          'last_cycle_inferred_at':logs['last_cycle'],'last_success_inferred_at':logs['last_success'],
          'scan_errors_in_recent_log_sample':logs['scan_errors'],
          'note':'systemd activo no garantiza scans exitosos; log sólo permite inferencia parcial'},cfg,source_name='systemd_allowlist_and_sanitized_log',available=logs['available'] or any(u['available'] for u in [systemd_read('vektor.service',cfg.allow_systemd)]))

    @router.get('/notification-policy', tags=['operations'])
    def policy(s=Depends(require_session)):
        realtime={'verified':False,'active':None}
        daily=systemd_read('vektor-daily-report.timer',cfg.allow_systemd)
        hourly=systemd_read('vektor-hourly-report.timer',cfg.allow_systemd)
        return package({'realtime':realtime,'hourly':{'active':hourly['status']=='active' if hourly['available'] else None,'verified':hourly['available']},
            'daily':{'active':daily['status']=='active' if daily['available'] else None,'verified':daily['available'],
              'on_calendar_documented':None, 'legacy_report_period':None},
            'documented_as_of':None,
            'historical_policy_drift':{'present_in_dossier':False,'description':'Not configured in universal edition'},
            'delivery_verified':False},cfg,['No se prueba entrega humana desde éxito de systemd'],source_name='systemd_and_documented_policy')

    @router.get('/diagnostics', tags=['operations'])
    def diagnostics(limit:int=Query(30,ge=1,le=200),cursor:str|None=None,s=Depends(require_operator)):
        logs=read_logs(cfg.log_path,200)
        if not logs['available']:raise HTTPException(503,'Log no disponible')
        digest=hashlib.sha256(json.dumps(logs['items'],sort_keys=True).encode()).hexdigest()[:20]
        offset=0
        if cursor:
            try:
                cur=store._decode(cursor)
                if cur.get('kind')!='logs' or cur.get('digest')!=digest:raise ValueError()
                offset=int(cur['off'])
            except (ValueError,TypeError,KeyError) as exc:
                raise HTTPException(400,'Cursor de diagnóstico inválido') from exc
        items=logs['items'][offset:offset+limit]
        next_cursor=store._cursor({'kind':'logs','digest':digest,'off':offset+limit}) if offset+limit<len(logs['items']) else None
        return package({'items':items,'next_cursor':next_cursor,'note':logs['note']},cfg,source_name='sanitized_vektor_log')

    @router.get('/quality', tags=['observability'])
    def quality(s=Depends(require_session)):
        sync=ensure_sync(); m=store.meta();state=read_state(cfg.state_path);logs=read_logs(cfg.log_path,10)
        return package({'mode':cfg.mode,'rows_indexed':store.overall(), 'invalid_rows':int(m.get('invalid',0)),
           'retention_cutoff':m.get('retention_cutoff'),'partial_line_bytes':int(m.get('partial_bytes',0)), 'offset_bytes':int(m.get('offset',0)),
           'file_bytes_at_sync':int(m.get('size_at_sync',0)), 'fully_indexed':sync.get('complete'),
           'last_index_sync':m.get('sync_at'),'historical_inventory_available':state['available'],
           'invalid_inventory_ips':state['invalid_ips'],'log_available':logs['available'],
           'geolocation':{'available':geo.resolver.available and cfg.mode=='live','coverage':None,'unknown':None,'reason':('Demo geográfica sintética, no GeoIP real' if cfg.mode=='demo' else 'Base local configurada; consulta /geo/overview' if geo.resolver.available else 'Sin base local GeoIP autorizada y legible')},
           'firewall_reconciliation':False,'event_timestamp_semantics':'UTC reference time: legacy processing or source observation; see event metadata',
           'overlap':'Legacy sources may overlap; counts are not unique requests',
           'source_rotation_generation':m.get('generation'), 'timezone_default':'UTC'},cfg,warnings_for(sync),source_name='index_and_source_metadata')

    @router.get('/geo/overview',tags=['geography'])
    def geo_overview(from_:str|None=Query(None,alias='from'),to:str|None=None,tz:str='UTC',
                     country:str|None=None,kind:str|None=None,asn:int|None=Query(None,ge=0,le=4294967295),ip:str|None=None,
                     zoom:float=Query(1,ge=1,le=16),bbox:str|None=Query(None,max_length=120),limit:int=Query(1500,ge=1,le=2000),source_id:str|None=None,target_id:str|None=None,s=Depends(require_session)):
        start,end,_=parse_filters(from_,to,tz)
        validate_scope(source_id,target_id)
        if country and not re.fullmatch('[A-Z]{2}',country): raise HTTPException(400,'Código de país inválido')
        if kind and kind not in KINDS: raise HTTPException(400,'Categoría inválida')
        ip=validate_ip(ip)
        bounds=None
        if bbox:
            try:
                bounds=[float(v) for v in bbox.split(',')]; w,so,e,n=bounds
                if not (-180<=w<=180 and -180<=e<=180 and -90<=so<=n<=90): raise ValueError()
            except ValueError: raise HTTPException(400,'bbox inválido')
        sync=ensure_sync(); geo.trigger()
        data=geo.snapshot(start,end,tz,country,kind,asn,ip,limit,zoom,bounds,source_id,target_id)
        return package(data,cfg,warnings_for(sync)+data['warnings'],source_name='local_geo_cache_and_event_index')

    @router.get('/stream/status',tags=['stream'])
    def stream_status(s=Depends(require_session)):
        return package({'enabled':cfg.mode=='live' and streaming_enabled(),'collector_running':bool(collector and collector.is_alive()),'collector_observed_at':journal.collector_observed_at,'collector_error':journal.collector_error,'enriched_at':journal.enriched_at,'head':journal.head(),'connections':journal.clients},cfg,source_name='local_index_journal')

    @router.get('/stream/events',tags=['stream'])
    def event_stream(request:Request,s=Depends(require_session)):
        if cfg.mode!='live' or not streaming_enabled():
            raise HTTPException(503,'Stream LIVE no habilitado')
        browser_session=sessions.get(request.cookies.get('vektor4_session'))
        if request.headers.get('Authorization') or not browser_session or (cfg.universal and browser_session.role=='viewer'): raise HTTPException(403,'Analyst browser session required for SSE')
        return journal.response(request,sessions)

    @router.get('/geo/status',tags=['geography'])
    def geo_status(s=Depends(require_session)):
        sync=ensure_sync(); geo.trigger()
        return package({'available':geo.resolver.available,'version':geo.resolver.version,'working':geo.working,
            'source':'synthetic' if cfg.mode=='demo' else 'local MaxMind','warnings':geo.resolver.errors,'target':geo.target()},cfg,warnings_for(sync),source_name='geo_configuration')

    @router.get('/geo/ip/{ip}',tags=['geography'])
    def geo_ip(ip:str,s=Depends(require_session)):
        ip=validate_ip(ip); sync=ensure_sync(); geo.trigger(); data=geo.detail(ip)
        if not data['history']['operations']: raise HTTPException(404,'IP sin operaciones indexadas')
        state=read_state(cfg.state_path); data['in_historical_inventory']=ip in state['ips'] if state['available'] else None
        return package(data,cfg,warnings_for(sync),source_name='local_geo_cache_and_event_index')

    @router.get('/sources')
    def sources(s=Depends(require_session)):
        return package({'items':[{'id':x.id,'type':x.type,'target_id':x.target_id,'status':source_status.get(x.id)} for x in cfg.sources]},cfg)
    @router.get('/targets')
    def targets(s=Depends(require_session)):
        return package({'items':list(cfg.targets)},cfg)
    @router.get('/detection-rules')
    def detection_rules(s=Depends(require_session)):
        return package({'items':[{'id':i,'category':k,'version':'1','source_types':['apache','nginx'],'limitation':'Path heuristic, not proof of attack'} for i,k,_ in RULES]},cfg)
    @router.get('/auth/audit')
    def audit(s=Depends(require_session)):
        if not credentials or s.role!='administrator':raise HTTPException(403,'Administrator required')
        with credentials.connect() as db:items=[dict(r) for r in db.execute('SELECT * FROM audit ORDER BY seq DESC LIMIT 100')]
        return package({'items':items},cfg)

    @router.get('/openapi.json', include_in_schema=False, tags=['meta'])
    def openapi_document(s=Depends(require_session)):
        from fastapi.openapi.utils import get_openapi
        return get_openapi(title=app.title,version=app.version,routes=app.routes,
                           description=app.description)

    app.include_router(router)
    web = Path(__file__).resolve().parent / 'web'
    @app.get('/')
    def root():
        return FileResponse(web / 'index.html')
    app.mount('/assets',StaticFiles(directory=web),name='assets')
    return app

