"""Local GeoIP enrichment. No network access, no production mutations."""
from __future__ import annotations
import ipaddress, json, math, os, threading, hashlib, copy
from collections import OrderedDict
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from pathlib import Path
from .store import now_utc, _meta, _read_meta
from .ingest import KINDS
from .rollups import prepare as prepare_rollups

# Documentation-only addresses; fictional mapping for visual tests, never live.
DEMO = {
 '203.0.113.10': ('US','Estados Unidos','NA','California','Los Ángeles',34.05,-118.24,64501,'Red demo A'),
 '203.0.113.20': ('DE','Alemania','EU','Berlín','Berlín',52.52,13.40,64502,'Red demo B'),
 '203.0.113.33': ('CN','China','AS','Shanghái','Shanghái',31.23,121.47,64503,'Red demo C'),
 '198.51.100.5': ('BR','Brasil','SA','São Paulo','São Paulo',-23.55,-46.63,64504,'Red demo D'),
 '198.51.100.17': ('SG','Singapur','AS','Singapur','Singapur',1.35,103.82,64505,'Red demo E'),
 '192.0.2.8': ('GB','Reino Unido','EU','Inglaterra','Londres',51.51,-0.12,64506,'Red demo F'),
 '192.0.2.50': ('IN','India','AS','Maharashtra','Mumbai',19.08,72.88,64507,'Red demo G'),
 '2001:db8::3': ('ZA','Sudáfrica','AF','Gauteng','Johannesburgo',-26.20,28.04,64508,'Red demo H'),
}
FIELDS='country_code country_name continent region city latitude longitude accuracy_radius_km asn asn_organization'.split()
CONTINENTS={'AF':'África','AS':'Asia','EU':'Europa','NA':'Norteamérica','SA':'Sudamérica','OC':'Oceanía','AN':'Antártida'}

def classify(ip):
    try: a=ipaddress.ip_address(ip)
    except ValueError: return 'invalid'
    if any(a in ipaddress.ip_network(n) for n in ('192.0.2.0/24','198.51.100.0/24','203.0.113.0/24','2001:db8::/32')): return 'documentation'
    for name in ('loopback','link_local','multicast','reserved','unspecified'):
        if getattr(a,'is_'+name): return name
    return 'public' if a.is_global else 'private_or_non_global'

def safe_coords(lat,lon):
    return isinstance(lat,(int,float)) and isinstance(lon,(int,float)) and math.isfinite(lat) and math.isfinite(lon) and -90<=lat<=90 and -180<=lon<=180

def localized(x):
    names=(x or {}).get('names',{}); return names.get('es') or names.get('en')

class Resolver:
    def __init__(self,mode,paths=None):
        self.mode=mode; self.readers={}; self.errors=[]; self.builds={}; self.version='demo-v1' if mode=='demo' else 'none'
        self.paths=paths if paths is not None else {k:os.getenv('VEKTOR_GEO_'+k.upper(),'') for k in ('city','country','asn')}
        if mode!='live': return
        versions=[]
        for k,p in self.paths.items():
            if not p: continue
            try:
                import maxminddb
                r=maxminddb.open_database(str(p)); m=r.metadata()
                if not m.database_type.lower().endswith(k): r.close(); raise ValueError('Tipo incorrecto')
                stat=Path(p).stat(); versions.append(f'{k}:{m.build_epoch}:{stat.st_size}:{stat.st_mtime_ns}')
                self.readers[k]=r; self.builds[k]=datetime.fromtimestamp(m.build_epoch,timezone.utc).isoformat()
                if (datetime.now(timezone.utc)-datetime.fromtimestamp(m.build_epoch,timezone.utc)).days>30: self.errors.append(k+' base con antigüedad superior a 30 días; revisar actualización')
            except Exception: self.errors.append(k+' no disponible (archivo, formato o lector)')
        if versions: self.version=hashlib.sha256('|'.join(versions).encode()).hexdigest()[:20]
    @property
    def available(self): return self.mode=='demo' or bool({'city','country'} & self.readers.keys())
    def close(self):
        for r in self.readers.values(): r.close()
    def resolve(self,ip):
        kind=classify(ip); d=dict.fromkeys(FIELDS); d.update(ip_class=kind,status=kind,version=self.version,resolved_at=now_utc())
        if self.mode=='demo' and ip in DEMO:
            d.update(dict(zip([x for x in FIELDS if x!='accuracy_radius_km'],DEMO[ip]))); d.update(status='synthetic',accuracy_radius_km=100); return d
        if kind!='public': return d
        if not self.readers: d['status']='geoip_not_configured'; return d
        try:
            records={k:r.get(ip) or {} for k,r in self.readers.items()}; c=records.get('city',{}) or records.get('country',{}); a=records.get('asn',{}); country=c.get('country',{}); loc=c.get('location',{})
            d.update(country_code=country.get('iso_code'),country_name=localized(country),continent=c.get('continent',{}).get('code'),region=localized((c.get('subdivisions') or [{}])[0]),city=localized(c.get('city')),asn=a.get('autonomous_system_number'),asn_organization=a.get('autonomous_system_organization'))
            if safe_coords(loc.get('latitude'),loc.get('longitude')): d.update(latitude=loc['latitude'],longitude=loc['longitude'],accuracy_radius_km=loc.get('accuracy_radius'))
            d['status']='resolved' if d['country_code'] else 'unresolved'
        except Exception: d['status']='error'
        return d

class GeoStore:
    def __init__(self,store,mode,resolver=None,targets=()):
        self.targets=targets; self.store=store; self.mode=mode; self.resolver=resolver or Resolver(mode); self.lock=threading.Lock(); self.working=False
        self.snapshot_cache=OrderedDict(); self.cache_lock=threading.Lock()
        with store.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS geo_cache(ip TEXT PRIMARY KEY,version TEXT,status TEXT,ip_class TEXT,country_code TEXT,country_name TEXT,continent TEXT,region TEXT,city TEXT,latitude REAL,longitude REAL,accuracy_radius_km REAL,asn INTEGER,asn_organization TEXT,resolved_at TEXT)')
            db.execute('CREATE INDEX IF NOT EXISTS geo_country_idx ON geo_cache(version,country_code)')
            db.execute('PRAGMA secure_delete=ON')
            db.execute('DELETE FROM geo_cache WHERE version<>?',(self.resolver.version,))
    def enrich(self,limit=1000):
        with self.lock:
            with self.store.connect() as db:
                ips=[r[0] for r in db.execute('SELECT DISTINCT e.ip FROM events e LEFT JOIN geo_cache g ON g.ip=e.ip AND g.version=? WHERE g.ip IS NULL LIMIT ?', (self.resolver.version,limit))]
            values=[]; cols=['ip','version','status','ip_class',*FIELDS,'resolved_at']
            for ip in ips:
                d=self.resolver.resolve(ip); d['ip']=ip; values.append([d[k] for k in cols])
            with self.store.connect() as db:
                db.executemany('INSERT OR REPLACE INTO geo_cache('+','.join(cols)+') VALUES('+','.join('?' for _ in cols)+')',values)
                if values: _meta(db,'geo_revision',int(_read_meta(db).get('geo_revision',0))+1)
            return len(values)
    def trigger(self):
        if self.mode=='demo': self.enrich(); return
        if self.working: return
        self.working=True
        def run():
            try: self.enrich()
            finally: self.working=False
        threading.Thread(target=run,daemon=True).start()
    def where(self,start,end,country=None,kind=None,asn=None,ip=None,source_id=None,target_id=None):
        w=['e.ts>=?','e.ts<?']; args=[self.resolver.version,start,end]
        if source_id: w.append('e.source_id=?'); args.append(source_id)
        if target_id: w.append('e.target_id=?'); args.append(target_id)
        if country: w.append('g.country_code=?'); args.append(country)
        if kind: w.append('EXISTS (SELECT 1 FROM event_kinds k WHERE k.event_seq=e.seq AND k.kind=?)'); args.append(kind)
        if asn is not None: w.append('g.asn=?'); args.append(asn)
        if ip: w.append('e.ip=?'); args.append(ip)
        return ' FROM events e LEFT JOIN geo_cache g ON e.ip=g.ip AND g.version=? WHERE '+' AND '.join(w),args
    def snapshot(self,start,end,tz='America/Santiago',country=None,kind=None,asn=None,ip=None,limit=2000,zoom=1,bbox=None,source_id=None,target_id=None):
        base,args=self.where(start,end,country,kind,asn,ip,source_id,target_id)
        # Non-geographic filters do not need a per-event geography join.
        plain = not country and asn is None
        events_base = ' FROM events e WHERE '+base.split(' WHERE ',1)[1] if plain else base
        event_args = args[1:] if plain else args
        with self.store.connect() as db:
            # One read transaction for all related aggregates.
            db.execute('BEGIN')
            # Cache only exact filters and exact committed data/enrichment revisions.
            meta=_read_meta(db)
            head=db.execute("SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='events'),0)").fetchone()[0]
            cache_key=(self.resolver.version,head,meta.get('epoch'),meta.get('geo_revision'),start,end,tz,country,kind,asn,ip,limit,zoom,tuple(bbox) if bbox else None,source_id,target_id)
            with self.cache_lock:
                if cache_key in self.snapshot_cache:
                    self.snapshot_cache.move_to_end(cache_key)
                    return copy.deepcopy(self.snapshot_cache[cache_key])
            # Exact hour/IP aggregation shared by global and temporal rollups.
            categories = None
            if plain and not kind and not ip:
                categories = prepare_rollups(db,start,end,source_id,target_id)
            if categories is None:
                db.execute("CREATE TEMP TABLE geo_hour_ip AS SELECT substr(e.ts,1,13)||':00:00Z' bucket,e.ip,COUNT(*) operations"+events_base+' GROUP BY bucket,e.ip',event_args)
            db.execute('CREATE TEMP TABLE geo_counts AS SELECT ip,SUM(operations) operations FROM geo_hour_ip GROUP BY ip')
            agg=' FROM geo_counts e LEFT JOIN geo_cache g ON e.ip=g.ip AND g.version=? WHERE 1=1'; ap=[self.resolver.version]
            r=dict(db.execute("SELECT COALESCE(SUM(e.operations),0) operations,COUNT(*) unique_ips,COUNT(DISTINCT g.country_code) countries,COALESCE(SUM(CASE WHEN g.country_code IS NOT NULL THEN e.operations ELSE 0 END),0) located_operations,COUNT(g.country_code) located_ips,COUNT(g.city) city_ips,COUNT(g.asn) asn_ips,COUNT(g.latitude) coordinate_ips,COUNT(CASE WHEN g.ip_class='public' THEN 1 END) eligible_ips,COUNT(CASE WHEN g.ip IS NULL THEN 1 END) pending_ips,MAX(g.resolved_at) last_enriched"+agg,ap).fetchone())
            r['coverage_pct']=round(100*r['located_ips']/r['unique_ips'],1) if r['unique_ips'] else None
            r['operation_coverage_pct']=round(100*r['located_operations']/r['operations'],1) if r['operations'] else None
            def groups(columns,where='',cap=250):
                return [dict(x) for x in db.execute('SELECT '+columns+',SUM(e.operations) operations,COUNT(*) unique_ips'+agg+where+' GROUP BY '+columns+' ORDER BY operations DESC LIMIT ?', [*ap,cap])]
            countries=groups('g.country_code,g.country_name',' AND g.country_code IS NOT NULL')
            regions=groups('g.country_code,g.region',' AND g.region IS NOT NULL'); cities=groups('g.country_code,g.city',' AND g.city IS NOT NULL'); continents=groups('g.continent',' AND g.continent IS NOT NULL'); asns=groups('g.asn,g.asn_organization',' AND g.asn IS NOT NULL'); ips=groups('e.ip,g.country_code,g.country_name,g.city',cap=20); classes=groups('g.ip_class,g.status')
            # Server-side grid clusters. Weighted centroids of observed coordinates only.
            cell=max(.25,20/max(1,zoom)); params=list(ap)
            spatial=agg+' AND g.latitude IS NOT NULL AND g.longitude IS NOT NULL'
            if bbox:
                west,south,east,north=bbox; spatial+=' AND g.latitude>=? AND g.latitude<=? AND '+('(g.longitude>=? OR g.longitude<=?)' if west>east else '(g.longitude>=? AND g.longitude<=?)'); params.extend([south,north,west,east])
            points=[dict(x) for x in db.execute('SELECT SUM(g.latitude*e.operations)/SUM(e.operations) latitude,SUM(g.longitude*e.operations)/SUM(e.operations) longitude,SUM(e.operations) operations,COUNT(*) unique_ips,COUNT(DISTINCT g.country_code) country_count,MAX(g.accuracy_radius_km) accuracy_radius_km,CASE WHEN COUNT(*)=1 THEN \'ip\' ELSE \'cluster\' END entity_type,CASE WHEN COUNT(DISTINCT g.country_code)=1 THEN MIN(g.country_code) END country_code,CASE WHEN COUNT(*)=1 THEN MIN(e.ip) END ip'+spatial+' GROUP BY CAST((g.latitude+90)/? AS INTEGER),CAST((g.longitude+180)/? AS INTEGER) ORDER BY operations DESC LIMIT ?', [*params,cell,cell,limit+1])]
            capped=len(points)>limit; points=points[:limit]
            # Group by UTC hour, then convert to local time with offset retained.
            hourly=[dict(x) for x in db.execute("SELECT bucket,SUM(operations) operations,COUNT(*) unique_ips FROM geo_hour_ip GROUP BY bucket ORDER BY bucket")]
            for h in hourly: h['label']=datetime.fromisoformat(h['bucket'].replace('Z','+00:00')).astimezone(ZoneInfo(tz)).isoformat(timespec='minutes')
            category_base=' FROM event_kinds k JOIN events e ON e.seq=k.event_seq'+('' if plain else ' LEFT JOIN geo_cache g ON e.ip=g.ip AND g.version=?')+' WHERE '+base.split(' WHERE ',1)[1]
            if categories is None:
                categories=[dict(x) for x in db.execute('SELECT k.kind,COUNT(*) operations'+category_base+' GROUP BY k.kind ORDER BY operations DESC,k.kind',event_args)]
            feed=[dict(x) for x in db.execute('SELECT e.id,e.ts,e.ip,e.kinds,e.finding_count count,e.sample_path,g.country_code,g.country_name,g.city,g.asn,g.latitude,g.longitude,g.accuracy_radius_km'+base+' ORDER BY e.ts DESC,e.id DESC LIMIT 30',args)]
            for e in feed: e['kinds']=json.loads(e['kinds'])
        state='demo' if self.mode=='demo' else 'geoip_not_configured' if not self.resolver.available else 'enrichment_pending' if r['pending_ips'] else 'degraded' if self.resolver.errors else 'empty' if not r['operations'] else 'partial' if r['located_ips']<r['unique_ips'] else 'available'
        result={'summary':r,'countries':countries,'regions':regions,'cities':cities,'continents':continents,'asn':asns,'ips':ips,'classes':classes,'points':points,'points_capped':capped,'timeline':hourly,'categories':categories,'events':feed,'geo_status':state,'version':self.resolver.version,'database_builds':self.resolver.builds,'warnings':self.resolver.errors,'target':self.target(target_id),'source':'synthetic' if self.mode=='demo' else 'local MaxMind databases'}
        with self.cache_lock:
            self.snapshot_cache[cache_key]=copy.deepcopy(result)
            self.snapshot_cache.move_to_end(cache_key)
            while len(self.snapshot_cache)>4: self.snapshot_cache.popitem(last=False)
        return result
    def target(self,target_id=None):
        if self.mode=='demo': return {'latitude':51.5,'longitude':-0.12,'label':'Synthetic demo destination'}
        # A combined view must not assign unrelated sources to one destination.
        if target_id:
            t=next((t for t in self.targets if t['id']==target_id),None)
            if t and safe_coords(t['latitude'],t['longitude']): return t
        return None
    def detail(self,ip):
        with self.store.connect() as db:
            g=db.execute('SELECT * FROM geo_cache WHERE ip=? AND version=?',(ip,self.resolver.version)).fetchone()
            s=dict(db.execute('SELECT COUNT(*) operations,MIN(ts) first_seen,MAX(ts) last_seen,SUM(finding_count) findings FROM events WHERE ip=?',(ip,)).fetchone())
            cats=[dict(x) for x in db.execute('SELECT k.kind,COUNT(*) operations FROM event_kinds k JOIN events e ON e.seq=k.event_seq WHERE e.ip=? GROUP BY k.kind ORDER BY operations DESC',(ip,))]
            series=[dict(x) for x in db.execute('SELECT substr(ts,1,10) day,COUNT(*) operations FROM events WHERE ip=? GROUP BY day ORDER BY day DESC LIMIT 90',(ip,))]
        return {'ip':ip,'geo':dict(g) if g else None,'history':s,'categories':cats,'series':series,'ip_class':classify(ip),'source':self.mode}
