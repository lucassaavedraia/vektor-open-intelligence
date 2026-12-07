"""Committed event sequence is the durable journal (SQLite AUTOINCREMENT).
No remote calls. A single collector per process; deploy with one worker.
"""
import asyncio
import json
import time
import threading
from datetime import datetime, timezone
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

class LiveJournal:
    def __init__(self, store, geo, replay_max_events=10000):
        self.store, self.geo = store, geo
        self.clients = 0
        self.lock = threading.Lock()
        self.max_clients = 8
        self.replay_max_events = replay_max_events
        self.collector_error = None
        self.collector_observed_at = None
        self.enriched_at = None
        with store.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS stream_meta(key TEXT PRIMARY KEY,val TEXT NOT NULL)')
            import uuid
            db.execute('INSERT OR IGNORE INTO stream_meta VALUES (?,?)', ('identity',uuid.uuid4().hex))
            self.identity = db.execute("SELECT val FROM stream_meta WHERE key='identity'").fetchone()[0]
    def head(self):
        with self.store.connect() as db:
            return db.execute("SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='events'),0)").fetchone()[0]
    def cursor(self, seq): return f'{self.identity}:{seq}'
    def parse(self, raw):
        try:
            identity, value = raw.split(':',1)
            if identity != self.identity or not value.isdigit() or len(value)>18: raise ValueError
            n=int(value)
            if n>self.head() or n<int(self.store.meta().get('retention_floor',0)): raise ValueError
            return n
        except (ValueError,AttributeError): return None
    def batch(self, after, limit=100):
        with self.store.connect() as db:
            rows=[dict(r) for r in db.execute('''SELECT e.seq,e.id,e.ts,e.ip,e.kinds,e.finding_count count,e.sample_path,e.source_id,e.source_type,e.target_id,e.event_type,e.action,
              g.country_code,g.country_name,g.city,g.asn,g.latitude,g.longitude,g.accuracy_radius_km,g.status geo_status
              FROM events e LEFT JOIN geo_cache g ON g.ip=e.ip AND g.version=?
              WHERE e.seq>? ORDER BY e.seq LIMIT ?''',(self.geo.resolver.version,after,limit))]
        for row in rows: row['kinds']=json.loads(row['kinds'])
        return rows
    @staticmethod
    def frame(kind, payload, cursor=None):
        return (f'id: {cursor}\n' if cursor else '')+f'event: {kind}\ndata: '+json.dumps(payload,ensure_ascii=False,separators=(',',':'))+'\n\n'
    def response(self, request, sessions):
        raw=request.headers.get('last-event-id')
        token=request.cookies.get('vektor4_session')
        with self.lock:
            if self.clients>=self.max_clients: raise HTTPException(429,'Límite de conexiones SSE')
            self.clients+=1
        async def generate():
            try:
                head=await asyncio.to_thread(self.head)
                after=await asyncio.to_thread(self.parse,raw) if raw else head
                if after is None or head-after>self.replay_max_events:
                    yield self.frame('resync_required',{'reason':'cursor_obsolete_or_backlog','schema':1},self.cursor(head))
                    return
                # Reconnection catch-up is never animated as new activity.
                resume_head=head
                yield self.frame('ready',{'schema':1,'head':head},self.cursor(after))
                heartbeat=0.0
                while not await request.is_disconnected():
                    if not sessions.get(token):
                        yield self.frame('session_expired',{'schema':1});return
                    head=await asyncio.to_thread(self.head)
                    if head-after>self.replay_max_events:
                        yield self.frame('resync_required',{'reason':'slow_consumer','schema':1},self.cursor(head));return
                    rows=await asyncio.to_thread(self.batch,after)
                    meta=await asyncio.to_thread(self.store.meta)
                    for row in rows:
                        if not sessions.get(token): return
                        after=row['seq']
                        age=(datetime.now(timezone.utc)-datetime.fromisoformat(row['ts'].replace('Z','+00:00'))).total_seconds()
                        row.update(schema=1,fresh=after>resume_head and meta.get('complete')=='true' and -5<=age<=120, published_at=datetime.now(timezone.utc).isoformat())
                        yield self.frame('observation',row,self.cursor(after))
                    if time.monotonic()-heartbeat>=10:
                        meta=await asyncio.to_thread(self.store.meta)
                        yield self.frame('heartbeat',{'schema':1,'available':meta.get('available')=='true','last_sync':meta.get('sync_at'),'offset':meta.get('offset'),'source_bytes':meta.get('size_at_sync'),'complete':meta.get('complete')=='true','collector_error':self.collector_error,'enriched_at':self.enriched_at})
                        heartbeat=time.monotonic()
                    await asyncio.sleep(.7 if rows else 2)
            finally:
                with self.lock:self.clients-=1
        return StreamingResponse(generate(),media_type='text/event-stream',headers={'X-Accel-Buffering':'no','Cache-Control':'no-store'})
