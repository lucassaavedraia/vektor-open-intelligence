"""Exact derived hourly counts; event rows remain the source of truth."""
from datetime import datetime, timedelta

# The existing index schema stays at version 3: these additive tables and
# triggers also work with the previous application's append/retention path.
_SCHEMA = '''
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS geo_rollup_hour_ip (
 bucket TEXT NOT NULL, source_id TEXT NOT NULL, target_id TEXT NOT NULL,
 ip TEXT NOT NULL, operations INTEGER NOT NULL CHECK(operations>=0),
 PRIMARY KEY(bucket,source_id,target_id,ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS geo_rollup_hour_kind (
 bucket TEXT NOT NULL, source_id TEXT NOT NULL, target_id TEXT NOT NULL,
 kind TEXT NOT NULL, operations INTEGER NOT NULL CHECK(operations>=0),
 PRIMARY KEY(bucket,source_id,target_id,kind)) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS geo_rollup_event_insert AFTER INSERT ON events BEGIN
 INSERT INTO geo_rollup_hour_ip VALUES(substr(NEW.ts,1,13)||':00:00.000000Z',NEW.source_id,COALESCE(NEW.target_id,''),NEW.ip,1)
 ON CONFLICT(bucket,source_id,target_id,ip) DO UPDATE SET operations=operations+1;
END;
CREATE TRIGGER IF NOT EXISTS geo_rollup_event_delete BEFORE DELETE ON events BEGIN
 UPDATE geo_rollup_hour_ip SET operations=operations-1 WHERE bucket=substr(OLD.ts,1,13)||':00:00.000000Z' AND source_id=OLD.source_id AND target_id=COALESCE(OLD.target_id,'') AND ip=OLD.ip;
 DELETE FROM geo_rollup_hour_ip WHERE bucket=substr(OLD.ts,1,13)||':00:00.000000Z' AND source_id=OLD.source_id AND target_id=COALESCE(OLD.target_id,'') AND ip=OLD.ip AND operations=0;
END;
CREATE TRIGGER IF NOT EXISTS geo_rollup_kind_insert AFTER INSERT ON event_kinds BEGIN
 INSERT INTO geo_rollup_hour_kind SELECT substr(ts,1,13)||':00:00.000000Z',source_id,COALESCE(target_id,''),NEW.kind,1 FROM events WHERE seq=NEW.event_seq
 ON CONFLICT(bucket,source_id,target_id,kind) DO UPDATE SET operations=operations+1;
END;
CREATE TRIGGER IF NOT EXISTS geo_rollup_kind_delete BEFORE DELETE ON event_kinds BEGIN
 UPDATE geo_rollup_hour_kind SET operations=operations-1 WHERE (bucket,source_id,target_id,kind) IN (SELECT substr(ts,1,13)||':00:00.000000Z',source_id,COALESCE(target_id,''),OLD.kind FROM events WHERE seq=OLD.event_seq);
 DELETE FROM geo_rollup_hour_kind WHERE operations=0 AND (bucket,source_id,target_id,kind) IN (SELECT substr(ts,1,13)||':00:00.000000Z',source_id,COALESCE(target_id,''),OLD.kind FROM events WHERE seq=OLD.event_seq);
END;
INSERT INTO geo_rollup_hour_ip
 SELECT substr(ts,1,13)||':00:00.000000Z',source_id,COALESCE(target_id,''),ip,COUNT(*) FROM events
 WHERE NOT EXISTS(SELECT 1 FROM meta WHERE key='geo_rollup_v1') GROUP BY 1,2,3,4;
INSERT INTO geo_rollup_hour_kind
 SELECT substr(e.ts,1,13)||':00:00.000000Z',e.source_id,COALESCE(e.target_id,''),k.kind,COUNT(*) FROM event_kinds k JOIN events e ON e.seq=k.event_seq
 WHERE NOT EXISTS(SELECT 1 FROM meta WHERE key='geo_rollup_v1') GROUP BY 1,2,3,4;
INSERT OR IGNORE INTO meta VALUES('geo_rollup_v1','ready');
COMMIT;
'''

def install_rollups(db):
    # No scan on subsequent startups. The first migration is transactional.
    if db.execute("SELECT 1 FROM meta WHERE key='geo_rollup_v1' AND val='ready'").fetchone():
        return
    db.executescript(_SCHEMA)

_HOUR_IP = '''CREATE TEMP TABLE geo_hour_ip AS
 SELECT bucket,ip,SUM(operations) operations FROM (
 SELECT substr(bucket,1,13)||':00:00Z' bucket,ip,operations FROM geo_rollup_hour_ip
 WHERE geo_rollup_hour_ip.bucket>=:lo AND geo_rollup_hour_ip.bucket<:hi
 AND (:source IS NULL OR source_id=:source) AND (:target IS NULL OR target_id=:target)
 UNION ALL
 SELECT substr(ts,1,13)||':00:00Z',ip,COUNT(*) FROM events
 WHERE ts>=:start AND ts<:lo AND (:source IS NULL OR source_id=:source) AND (:target IS NULL OR target_id=:target) GROUP BY 1,2
 UNION ALL
 SELECT substr(ts,1,13)||':00:00Z',ip,COUNT(*) FROM events
 WHERE ts>=:hi AND ts<:end AND (:source IS NULL OR source_id=:source) AND (:target IS NULL OR target_id=:target) GROUP BY 1,2
 ) GROUP BY bucket,ip'''

_HOUR_KIND = '''SELECT kind,SUM(operations) operations FROM (
 SELECT kind,operations FROM geo_rollup_hour_kind WHERE bucket>=:lo AND bucket<:hi
 AND (:source IS NULL OR source_id=:source) AND (:target IS NULL OR target_id=:target)
 UNION ALL
 SELECT k.kind,COUNT(*) FROM events e JOIN event_kinds k ON k.event_seq=e.seq
 WHERE e.ts>=:start AND e.ts<:lo AND (:source IS NULL OR e.source_id=:source) AND (:target IS NULL OR e.target_id=:target) GROUP BY k.kind
 UNION ALL
 SELECT k.kind,COUNT(*) FROM events e JOIN event_kinds k ON k.event_seq=e.seq
 WHERE e.ts>=:hi AND e.ts<:end AND (:source IS NULL OR e.source_id=:source) AND (:target IS NULL OR e.target_id=:target) GROUP BY k.kind
 ) GROUP BY kind ORDER BY operations DESC,kind'''

def _iso(d):
    return d.isoformat(timespec='microseconds').replace('+00:00','Z')

def _parse(s):
    d=datetime.fromisoformat(s.replace('Z','+00:00'))
    if not s.endswith('Z') or _iso(d)!=s: raise ValueError('not canonical UTC')
    return d

def prepare(db,start,end,source_id,target_id):
    """Return exact categories and create the shared hour/IP table, or fallback.

    Only full UTC hours use persistent counts. Both partial edges use raw rows.
    The caller retains the old query for unsupported filter combinations.
    """
    try:
        a,b=_parse(start),_parse(end)
        lo=a.replace(minute=0,second=0,microsecond=0)
        if lo<a: lo+=timedelta(hours=1)
        hi=b.replace(minute=0,second=0,microsecond=0)
    except (ValueError,OverflowError): return None
    if lo>=hi: return None
    p=dict(start=start,end=end,lo=_iso(lo),hi=_iso(hi),source=source_id or None,target=target_id or None)
    db.execute(_HOUR_IP,p)
    return [dict(r) for r in db.execute(_HOUR_KIND,p)]
