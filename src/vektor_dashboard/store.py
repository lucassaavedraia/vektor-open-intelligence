from __future__ import annotations
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
from .connectors import SecurityConnector, Source
from .rollups import install_rollups
from .ingest import utc_iso, KINDS, SourceUnavailable, first_line_signature, parse_line, safe_open, MAX_LINE

SCHEMA = '''
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, val TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  ip TEXT NOT NULL,
  kinds TEXT NOT NULL,
  finding_count INTEGER NOT NULL,
  sample_path TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_ts_idx ON events(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS events_ip_idx ON events(ip, ts);
CREATE TABLE IF NOT EXISTS event_kinds(event_seq INTEGER NOT NULL, kind TEXT NOT NULL,
  PRIMARY KEY(event_seq, kind), FOREIGN KEY(event_seq) REFERENCES events(seq));
'''


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _read_meta(conn):
    return dict(conn.execute('SELECT key,val FROM meta').fetchall())


def _meta(conn, key, val):
    conn.execute('INSERT INTO meta(key,val) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET val=excluded.val', (key, str(val)))


def _event_dict(row):
    x = dict(row)
    x['kinds'] = json.loads(x.pop('kinds'))
    x['count'] = x.pop('finding_count')
    return x

class EventStore:
    def __init__(self, path: Path, cursor_key: bytes | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.cursor_key = cursor_key or os.urandom(32)
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript(SCHEMA)
            columns = [r['name'] for r in db.execute('PRAGMA table_info(event_kinds)')]
            if 'event_id' in columns:
                # One-time migration of our OWN SQLite index, no VEKTOR file writes.
                db.executescript('''
                BEGIN IMMEDIATE;
                DROP INDEX IF EXISTS event_kinds_kind_idx;
                CREATE TABLE event_kinds_v2(event_seq INTEGER NOT NULL,kind TEXT NOT NULL,
                   PRIMARY KEY(event_seq,kind),FOREIGN KEY(event_seq) REFERENCES events(seq));
                INSERT INTO event_kinds_v2(event_seq,kind)
                   SELECT e.seq,k.kind FROM event_kinds k JOIN events e ON e.id=k.event_id;
                DROP TABLE event_kinds;
                ALTER TABLE event_kinds_v2 RENAME TO event_kinds;
                CREATE INDEX event_kinds_kind_idx ON event_kinds(kind,event_seq);
                COMMIT;
                ''')
            db.execute('CREATE INDEX IF NOT EXISTS event_kinds_kind_idx ON event_kinds(kind,event_seq)')
            cols={r['name'] for r in db.execute('PRAGMA table_info(events)')}
            for name,decl in [('source_id',"TEXT NOT NULL DEFAULT 'legacy'"),('source_type',"TEXT NOT NULL DEFAULT 'legacy'"),('target_id','TEXT'),('observed_at','TEXT'),('ingested_at','TEXT'),('action',"TEXT NOT NULL DEFAULT 'legacy_block_recorded'"),('event_type',"TEXT NOT NULL DEFAULT 'legacy_operation'")]:
                if name not in cols: db.execute(f'ALTER TABLE events ADD COLUMN {name} {decl}')
            db.execute('CREATE INDEX IF NOT EXISTS events_source_ts ON events(source_id,ts)')
            db.execute('CREATE INDEX IF NOT EXISTS events_target_ts ON events(target_id,ts)')
            db.execute('CREATE INDEX IF NOT EXISTS events_ts_ip ON events(ts,ip)')
            db.execute('CREATE INDEX IF NOT EXISTS events_target_ts_id ON events(target_id,ts DESC,id DESC)')
            db.execute('CREATE INDEX IF NOT EXISTS events_source_ts_id ON events(source_id,ts DESC,id DESC)')
            db.execute('PRAGMA user_version=3')
            install_rollups(db)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA busy_timeout=10000')
        db.execute('PRAGMA foreign_keys=ON')
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def meta(self):
        with self.connect() as db:
            return _read_meta(db)

    def ingest(self, source: Path, max_lines: int = 50_000, spec: Source|None=None):
        """Atomic batch: row inserts and consumed byte offset commit together."""
        if max_lines < 1 or max_lines > 500_000:
            raise ValueError('max_lines invalid')
        prefix='source:'+spec.id+':' if spec else ''
        connector=SecurityConnector(spec) if spec else None
        def put(db,key,val): _meta(db,prefix+key,val)
        with self.lock:
            try:
                handle = safe_open(source)
            except SourceUnavailable:
                with self.connect() as db:
                    put(db, 'available', 'false')
                    put(db, 'sync_at', now_utc())
                return {'available': False, 'inserted': 0, 'complete': False}
            with handle:
                st = os.fstat(handle.fileno())
                head = first_line_signature(handle)
                with self.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    all_meta = _read_meta(db)
                    meta = {k[len(prefix):]:v for k,v in all_meta.items() if k.startswith(prefix)}
                    meta['retention_cutoff'] = all_meta.get('retention_cutoff')
                    offset = int(meta.get('offset', '0'))
                    changed = (meta.get('dev') != str(st.st_dev) or meta.get('inode') != str(st.st_ino)
                               or int(meta.get('offset', '0')) > st.st_size
                               or (meta.get('head') not in (None, 'incomplete', head) and head != 'incomplete'))
                    if changed or not meta.get('generation'):
                        generation = uuid.uuid4().hex
                        offset = 0
                        put(db, 'generation', generation)
                        put(db, 'epoch', int(meta.get('epoch', '0')) + 1)
                        if spec: _meta(db,'epoch',int(_read_meta(db).get('epoch',0))+1)
                    else:
                        generation = meta['generation']
                    handle.seek(offset)
                    discarding = not changed and meta.get('discarding_line')=='true'
                    inserted = 0
                    invalid = 0
                    consumed = 0
                    partial = 0
                    for _ in range(max_lines):
                        start = handle.tell()
                        raw = handle.readline(MAX_LINE + 1)
                        if not raw:
                            break
                        if discarding:
                            # Continue an already rejected oversized record, never parse its suffix.
                            discarding = not raw.endswith(b'\n')
                            consumed += 1
                            offset = handle.tell()
                            continue
                        if not raw.endswith(b'\n') and len(raw) <= MAX_LINE:
                            handle.seek(start)
                            partial = len(raw)
                            break
                        if len(raw) > MAX_LINE:
                            # Bounded chunks, checkpoint the discard state across restarts.
                            discarding = not raw.endswith(b'\n')
                            invalid += 1
                        else:
                            try:
                                n=connector.normalize(raw) if connector else None
                                ts, ip, kinds, count, safe = (n.ts,n.ip,n.kinds,n.count,n.path) if n else parse_line(raw)
                                if meta.get('retention_cutoff') and ts < meta['retention_cutoff']:
                                    consumed += 1
                                    offset = handle.tell()
                                    continue
                                event_id = hashlib.blake2s((f'{spec.id}:external:{n.external_id}' if n and n.external_id else f'{prefix}{generation}:{start}').encode(), digest_size=16).hexdigest()
                                cur = db.execute('INSERT OR IGNORE INTO events(id,ts,ip,kinds,finding_count,sample_path,source_id,source_type,target_id,observed_at,ingested_at,action,event_type) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                                                 (event_id, ts, ip, json.dumps(kinds), count, safe, spec.id if spec else 'legacy',spec.type if spec else 'legacy',spec.target_id if spec else None,n.observed_at if n else None,now_utc(),n.action if n else 'legacy_block_recorded',n.event_type if n else 'legacy_operation'))
                                if cur.rowcount:
                                    inserted += 1
                                    db.executemany('INSERT INTO event_kinds(event_seq,kind) VALUES (?,?)', [(cur.lastrowid, k) for k in kinds])
                            except (ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError):
                                invalid += 1
                        consumed += 1
                        offset = handle.tell()
                    else:
                        # May have more data; caller sees 'partial' until final batch.
                        pass
                    if consumed < max_lines:
                        offset = handle.tell() if partial == 0 else offset
                    complete = offset == st.st_size and not partial and not discarding
                    put(db, 'dev', st.st_dev)
                    put(db, 'inode', st.st_ino)
                    put(db, 'head', head)
                    put(db, 'offset', offset)
                    put(db, 'size_at_sync', st.st_size)
                    put(db, 'generation', generation)
                    put(db, 'invalid', int(meta.get('invalid', 0)) + invalid)
                    put(db, 'partial_bytes', partial)
                    put(db, 'discarding_line', str(discarding).lower())
                    put(db, 'complete', 'true' if complete else 'false')
                    put(db, 'available', 'true')
                    put(db, 'sync_at', now_utc())
                    return {'available': True, 'inserted': inserted, 'invalid_new': invalid,
                            'complete': complete, 'offset': offset, 'size': st.st_size}

    def retention(self, cutoff, *, apply=False):
        """Offline, explicit monotonic processed-time cutoff; no automatic deletion."""
        cutoff = utc_iso(cutoff)
        if cutoff > utc_iso(datetime.now(timezone.utc).isoformat()):
            raise ValueError('Retention cutoff cannot be in the future')
        with self.lock, self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            meta = _read_meta(db)
            if meta.get('retention_cutoff') and cutoff < meta['retention_cutoff']:
                raise ValueError('Retention cutoff cannot move backward')
            count, maximum = db.execute('SELECT COUNT(*),COALESCE(MAX(seq),0) FROM events WHERE ts<?',(cutoff,)).fetchone()
            if apply:
                db.execute('DELETE FROM event_kinds WHERE event_seq IN (SELECT seq FROM events WHERE ts<?)',(cutoff,))
                db.execute('DELETE FROM events WHERE ts<?',(cutoff,))
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='geo_cache'").fetchone():
                    db.execute('DELETE FROM geo_cache WHERE NOT EXISTS (SELECT 1 FROM events WHERE events.ip=geo_cache.ip)')
                _meta(db,'retention_cutoff',cutoff)
                _meta(db,'retention_floor',max(int(meta.get('retention_floor',0)),maximum))
                _meta(db,'epoch',int(meta.get('epoch',0))+1)
            return {'cutoff':cutoff,'events':count,'applied':apply,'deleted_sequence_max':maximum}

    def totals(self, start: str, end: str):
        with self.connect() as db:
            r = db.execute('SELECT COUNT(*) n, COUNT(DISTINCT ip) ips, SUM(finding_count) findings '
                           'FROM events WHERE ts>=? AND ts<?', (start, end)).fetchone()
            return {'operations': r['n'], 'unique_ips': r['ips'], 'findings': r['findings'] or 0}

    def overall(self):
        with self.connect() as db:
            return db.execute('SELECT COUNT(*) FROM events').fetchone()[0]

    def _cursor(self, obj):
        raw = json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()
        sig = hmac.new(self.cursor_key, raw, hashlib.sha256).digest()[:20]
        return base64.urlsafe_b64encode(raw + b'.' + sig).decode().rstrip('=')

    def _decode(self, cursor):
        try:
            if len(cursor) > 2048:
                raise ValueError('cursor too long')
            blob = base64.urlsafe_b64decode(cursor + '=' * (-len(cursor) % 4))
            raw, sig = blob[:-21], blob[-20:]
            if blob[-21:-20] != b'.': raise ValueError('bad separator')
            if not hmac.compare_digest(hmac.new(self.cursor_key, raw, hashlib.sha256).digest()[:20], sig):
                raise ValueError('bad signature')
            return json.loads(raw)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            raise ValueError('Cursor inválido') from exc

    def events(self, start, end, ip, kind, limit, cursor, source_id=None,target_id=None):
        filters = {'from':start,'to':end,'ip':ip,'kind':kind,'source_id':source_id,'target_id':target_id}
        signature = hashlib.sha256(json.dumps(filters, sort_keys=True).encode()).hexdigest()[:24]
        with self.connect() as db:
            epoch = int(_read_meta(db).get('epoch', 0))
            last = None
            if cursor:
                c = self._decode(cursor)
                if c.get('s') != signature or c.get('e') != epoch or c.get('kind') != 'events':
                    raise ValueError('Cursor no pertenece a estos filtros o generación')
                high = int(c['h'])
                last = (c['t'], c['id'])
            else:
                high = db.execute('SELECT COALESCE(MAX(seq),0) FROM events').fetchone()[0]
            where = ['ts>=?', 'ts<?', 'seq<=?']
            args = [start, end, high]
            if source_id: where.append('source_id=?'); args.append(source_id)
            if target_id: where.append('target_id=?'); args.append(target_id)
            if ip:
                where.append('ip=?'); args.append(ip)
            if kind:
                where.append('seq IN (SELECT event_seq FROM event_kinds WHERE kind=?)'); args.append(kind)
            if last:
                where.append('(ts<? OR (ts=? AND id<?))'); args.extend([last[0], last[0], last[1]])
            query = 'SELECT id,ts,ip,kinds,finding_count,sample_path,source_id,source_type,target_id,observed_at,ingested_at,action,event_type FROM events WHERE ' + ' AND '.join(where) + ' ORDER BY ts DESC,id DESC LIMIT ?'  # nosec B608 - only constant SQL fragments; values bound separately
            rows = db.execute(query, [*args, limit + 1]).fetchall()
            has_more = len(rows) > limit
            rows = rows[:limit]
            next_cursor = None
            if has_more and rows:
                last_row = rows[-1]
                next_cursor = self._cursor({'kind': 'events','s': signature,'e': epoch,'h': high,'t': last_row['ts'],'id': last_row['id']})
            return {'items': [_event_dict(r) for r in rows], 'next_cursor': next_cursor}

    def categories(self, start, end):
        with self.connect() as db:
            rows = db.execute('SELECT k.kind, COUNT(*) total FROM event_kinds k JOIN events e ON e.seq=k.event_seq '
                              'WHERE e.ts>=? AND e.ts<? GROUP BY k.kind', (start,end)).fetchall()
        counts = {r['kind']:r['total'] for r in rows}
        return [{'kind': k, 'operations': counts.get(k,0)} for k in KINDS]

    def top_ips(self, start, end, limit=7):
        with self.connect() as db:
            rows = db.execute('SELECT ip, COUNT(*) operations, MIN(ts) first_seen, MAX(ts) last_seen FROM events '
                              'WHERE ts>=? AND ts<? GROUP BY ip ORDER BY operations DESC,ip ASC LIMIT ?', (start,end,limit)).fetchall()
            return [dict(row) for row in rows]

    def series(self, start, end, zone: str, bucket: str):
        tz = ZoneInfo(zone)
        counts = Counter(); uniq = defaultdict(set)
        start_dt = datetime.fromisoformat(start.replace('Z','+00:00'))
        end_dt = datetime.fromisoformat(end.replace('Z','+00:00'))
        with self.connect() as db:
            cur = db.execute('SELECT ts,ip FROM events WHERE ts>=? AND ts<? ORDER BY ts', (start,end))
            for r in cur:
                t = datetime.fromisoformat(r['ts'].replace('Z','+00:00')).astimezone(tz)
                key = t.strftime('%Y-%m-%d') if bucket=='day' else t.strftime('%Y-%m-%d %H:00 %z')
                counts[key] += 1; uniq[key].add(r['ip'])
        results=[]
        if bucket=='day':
            day=start_dt.astimezone(tz).date()
            final_day=(end_dt-timedelta(microseconds=1)).astimezone(tz).date()
            while day<=final_day:
                key=day.isoformat()
                results.append({'bucket':key,'label':day.strftime('%d/%m'),
                     'operations':counts[key],'unique_ips':len(uniq[key])})
                day+=timedelta(days=1)
        else:
            # Traverse UTC hours: Chile fallback creates two distinct local labels with offsets.
            instant=start_dt.replace(minute=0,second=0,microsecond=0)
            while instant<end_dt:
                local=instant.astimezone(tz)
                key=local.strftime('%Y-%m-%d %H:00 %z')
                results.append({'bucket':key,'label':local.strftime('%d/%m %H:00 %z'),
                    'operations':counts[key],'unique_ips':len(uniq[key])})
                instant+=timedelta(hours=1)
        return results

    def ip_stats(self):
        with self.connect() as db:
            rows = db.execute('SELECT ip,COUNT(*) operations,MIN(ts) first_seen,MAX(ts) last_seen '
                              'FROM events GROUP BY ip').fetchall()
            return {r['ip']: dict(r) for r in rows}
