import json
import pytest
from vektor_dashboard.store import EventStore
from vektor_dashboard.geo import GeoStore
from vektor_dashboard.connectors import Source
import vektor_dashboard.geo as geo_module

A='2026-01-01T00:00:00.000000Z'
B='2026-01-01T04:00:00.000000Z'

def record(i, hour, minute, ip, kinds):
    return json.dumps({'event_id':str(i),'processed_at':f'2026-01-01T{hour:02d}:{minute:02d}:00Z','source_ip':ip,'categories':kinds,'finding_count':len(kinds),'sanitized_path':'/example'})+'\n'

def fixture(tmp_path):
    store=EventStore(tmp_path/'index.sqlite3')
    p=tmp_path/'one.jsonl'; q=tmp_path/'two.jsonl'
    p.write_text(''.join(record(i,h,m,'203.0.113.10' if i%2 else '198.51.100.5',['SCANNER','WP_PROBE'] if i%3 else ['SCANNER']) for i,(h,m) in enumerate([(0,0),(0,29),(0,30),(1,0),(1,59),(2,0),(3,0),(3,29),(3,30),(4,0)])))
    q.write_text(record(0,1,0,'192.0.2.8',['WP_PROBE'])+record(1,2,1,'203.0.113.10',['SCANNER']))
    one=Source('one','jsonl',p,'t1'); two=Source('two','jsonl',q,None)
    store.ingest(p,spec=one);store.ingest(q,spec=two)
    g=GeoStore(store,'demo');g.enrich()
    return store,g,p,one

def compare(g,monkeypatch,start=A,end=B,**kwargs):
    g.snapshot_cache.clear()
    fast=g.snapshot(start,end,'UTC',**kwargs)
    with monkeypatch.context() as m:
        m.setattr(geo_module,'prepare_rollups',lambda *a,**k:None)
        g.snapshot_cache.clear()
        slow=g.snapshot(start,end,'UTC',**kwargs)
    assert fast==slow
    return fast

@pytest.mark.parametrize('kwargs',[{}, {'source_id':'one'}, {'source_id':'two'}, {'target_id':'t1'}, {'target_id':'missing'}, {'source_id':"one' OR 1=1 --"}, {'country':'US'}, {'asn':64501}, {'kind':'WP_PROBE'}, {'ip':'203.0.113.10'}, {'bbox':[170,-90,-170,90],'zoom':4,'limit':1}])
def test_exact_geo_snapshot(tmp_path,monkeypatch,kwargs):
    _,g,_,_=fixture(tmp_path)
    compare(g,monkeypatch,**kwargs)
    compare(g,monkeypatch,'2026-01-01T00:30:00.000000Z','2026-01-01T03:30:00.000000Z',**kwargs)
    compare(g,monkeypatch,'2026-01-01T01:15:00.000000Z','2026-01-01T01:45:00.000000Z',**kwargs)

def test_incremental_dedupe_retention(tmp_path,monkeypatch):
    s,g,p,one=fixture(tmp_path)
    before=compare(g,monkeypatch)['summary']['operations']
    with p.open('a') as f:
        f.write(record(1,1,10,'192.0.2.8',['SCANNER'])) # duplicate external id
        f.write(record(99,2,30,'192.0.2.8',['SCANNER','WP_PROBE']))
    assert s.ingest(p,spec=one)['inserted']==1
    assert compare(g,monkeypatch)['summary']['operations']==before+1
    s.retention('2026-01-01T01:30:00Z',apply=True)
    after=compare(g,monkeypatch)['summary']['operations']
    assert after<before
    assert compare(g,monkeypatch,'2026-01-01T01:30:00.000000Z',B)['summary']['operations']==after
    with s.connect() as db:
        assert db.execute('SELECT SUM(operations) FROM geo_rollup_hour_ip').fetchone()[0]==s.overall()
        assert db.execute('SELECT SUM(operations) FROM geo_rollup_hour_kind').fetchone()[0]==db.execute('SELECT COUNT(*) FROM event_kinds').fetchone()[0]

def test_backfill_and_transaction_rollback(tmp_path,monkeypatch):
    s,g,p,one=fixture(tmp_path)
    expected=compare(g,monkeypatch)
    with s.connect() as db:
        for sql in ('DROP TRIGGER geo_rollup_event_insert','DROP TRIGGER geo_rollup_event_delete','DROP TRIGGER geo_rollup_kind_insert','DROP TRIGGER geo_rollup_kind_delete','DROP TABLE geo_rollup_hour_ip','DROP TABLE geo_rollup_hour_kind',"DELETE FROM meta WHERE key='geo_rollup_v1'"):
            db.execute(sql)
    s=EventStore(s.path);g=GeoStore(s,'demo')
    assert compare(g,monkeypatch)==expected
    s=EventStore(s.path);g=GeoStore(s,'demo')
    assert compare(g,monkeypatch)==expected
    with pytest.raises(RuntimeError):
        with s.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM event_kinds');db.execute('DELETE FROM events')
            raise RuntimeError('rollback fixture')
    assert compare(g,monkeypatch)==expected
