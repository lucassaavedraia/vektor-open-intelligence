import argparse,json,tempfile,time,resource,sys
from pathlib import Path
from datetime import datetime,timezone
from vektor_dashboard.store import EventStore
from vektor_dashboard.connectors import Source
from vektor_dashboard.geo import GeoStore
from vektor_dashboard.stream import LiveJournal
p=argparse.ArgumentParser();p.add_argument('--rows',type=int,default=220000);p.add_argument('--ips',type=int,default=5000);a=p.parse_args();assert 1<=a.rows<=1000000
with tempfile.TemporaryDirectory() as d:
 root=Path(d);src=root/'synthetic.jsonl';ts=datetime.now(timezone.utc).isoformat(); t=time.perf_counter()
 with src.open('w') as f:
  for i in range(a.rows):f.write(json.dumps({'event_id':str(i),'processed_at':ts,'source_ip':f'2001:db8::{i%a.ips:x}','categories':['SCANNER'],'finding_count':1,'sanitized_path':'/example'})+'\n')
 db=EventStore(root/'index.sqlite3');spec=Source('fixture','jsonl',src);t=time.perf_counter()
 while True:
  r=db.ingest(src,max_lines=10000,spec=spec)
  if r['complete']:break
 ingest=time.perf_counter()-t;assert db.overall()==a.rows
 g=GeoStore(db,'live');t=time.perf_counter()
 while g.enrich(1000):pass
 enrich=time.perf_counter()-t
 j=LiveJournal(db,g); times=[]
 for _ in range(50):
  t=time.perf_counter();assert len(j.batch(max(0,a.rows-100)))==min(a.rows,100);times.append((time.perf_counter()-t)*1000)
 t=time.perf_counter();snap=g.snapshot('2000','2099','UTC');snapshot=time.perf_counter()-t;assert snap['summary']['operations']==a.rows
 print(json.dumps({'rows':a.rows,'ips':min(a.rows,a.ips),'synthetic':True,'geo':'documentation addresses, no coordinates','ingestion_seconds':round(ingest,3),'enrichment_seconds':round(enrich,3),'snapshot_seconds':round(snapshot,3),'journal_batch_100_p95_ms':round(sorted(times)[47],3),'index_bytes':db.path.stat().st_size,'max_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'python':sys.version.split()[0]},indent=2))
