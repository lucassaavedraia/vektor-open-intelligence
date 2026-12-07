import json
from vektor_dashboard.store import EventStore
from vektor_dashboard.geo import GeoStore
from vektor_dashboard.connectors import Source

def test_feed_indexes_order_and_snapshot(tmp_path):
    store=EventStore(tmp_path/'index.sqlite3')
    for source_id,target in [('fixture','target'),('other','second')]:
        p=tmp_path/(source_id+'.jsonl')
        p.write_text(''.join(json.dumps({'event_id':str(i),'processed_at':'2026-01-03T00:15:00Z','source_ip':'192.0.2.5','categories':['SCANNER'],'finding_count':1,'sanitized_path':'/example'})+'\n' for i in range(100)))
        store.ingest(p,spec=Source(source_id,'jsonl',p,target))
    g=GeoStore(store,'demo');g.enrich()
    a,b='2026-01-01T00:17:00.000000Z','2026-01-07T00:31:00.000000Z'
    cases=[{}, {'target_id':'target'}, {'source_id':'fixture'}, {'source_id':'fixture','target_id':'target'}, {'target_id':'missing'}, {'target_id':"target' OR 1=1 --"}]
    before=[]
    for kw in cases:
        g.snapshot_cache.clear(); before.append(g.snapshot(a,b,'UTC',**kw))
    assert len(before[1]['events'])==30
    assert before[1]['summary']['operations']==100
    for key,idx in [('target_id','events_target_ts_id'),('source_id','events_source_ts_id')]:
        with store.connect() as db:
            # Fixed SQL alternatives; bound filter values.
            sql={'target_id':'SELECT id,ts FROM events WHERE target_id=? AND ts>=? AND ts<? ORDER BY ts DESC,id DESC LIMIT 30','source_id':'SELECT id,ts FROM events WHERE source_id=? AND ts>=? AND ts<? ORDER BY ts DESC,id DESC LIMIT 30'}[key]
            plan=[r[3] for r in db.execute('EXPLAIN QUERY PLAN '+sql,('target' if key=='target_id' else 'fixture',a,b))]
            assert any(idx in line for line in plan),plan
            assert not any('TEMP B-TREE' in line for line in plan),plan
    with store.connect() as db:
        db.execute('DROP INDEX events_target_ts_id');db.execute('DROP INDEX events_source_ts_id')
    for kw,expected in zip(cases,before):
        g.snapshot_cache.clear(); assert g.snapshot(a,b,'UTC',**kw)==expected
    store=EventStore(store.path)
    with store.connect() as db:
        names={r['name'] for r in db.execute('PRAGMA index_list(events)')}
        assert {'events_target_ts_id','events_source_ts_id'} <= names
