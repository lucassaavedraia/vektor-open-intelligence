import json
from datetime import datetime,timezone
from pathlib import Path
from vektor_dashboard.ingest import parse_line, safe_path, KINDS
from vektor_dashboard.store import EventStore


def sample(ts='2026-04-05T02:30:00Z', ip='203.0.113.10',kinds=None,path='/wp-login.php'):
    return (json.dumps({'ts':ts,'ip':ip,'kinds':kinds or ['SCANNER','WP_PROBE'],
                       'count':4,'sample_path':path})+'\n').encode()


def test_ingest_idempotence_partial_and_invalid(tmp_path):
    src=tmp_path/'events.jsonl';src.write_bytes(sample()+b'{"ts":"unfinished')
    db=EventStore(tmp_path/'index.db')
    result=db.ingest(src)
    assert result['inserted']==1 and not result['complete']
    assert db.overall()==1
    assert db.ingest(src)['inserted']==0
    with src.open('ab') as f:f.write(b'"}\n'+b'not-json\n'+sample(ip='198.51.100.17'))
    last=db.ingest(src)
    assert last['complete'] and last['inserted']==1 and last['invalid_new']==2
    assert db.overall()==2
    assert db.meta()['invalid']=='2'
    assert db.ingest(src)['inserted']==0


def test_rotation_truncation_epoch_and_cursor(tmp_path):
    path=tmp_path/'events.jsonl';db=EventStore(tmp_path/'index.db')
    path.write_bytes(sample())
    db.ingest(path)
    start,end='2026-04-01T00:00:00.000000Z','2026-04-10T00:00:00.000000Z'
    page=db.events(start,end,None,None,1,None)
    # New generation after atomic rename, preserve historical records.
    replacement=tmp_path/'new';replacement.write_bytes(sample(ip='198.51.100.2'))
    replacement.replace(path)
    db.ingest(path)
    assert db.overall()==2
    assert db.meta()['epoch']=='2'
    # Truncation same inode triggers a third generation.
    path.write_bytes(sample(ip='198.51.100.9'))
    db.ingest(path)
    assert db.overall()==3
    assert db.meta()['epoch']=='3'


def test_multikind_not_additive_and_ip_cardinality(tmp_path):
    path=tmp_path/'events.jsonl'
    path.write_bytes(sample(ip='203.0.113.10')+sample(ip='203.0.113.10',ts='2026-04-05T03:30:00Z'))
    db=EventStore(tmp_path/'index.db');db.ingest(path)
    cats=db.categories('2026-04-01','2026-04-06')
    assert sum(item['operations'] for item in cats)==4
    total=db.totals('2026-04-01','2026-04-06')
    assert total['operations']==2 and total['unique_ips']==1 and total['findings']==8


def test_dst_fall_back_preserves_two_local_hours(tmp_path):
    from zoneinfo import ZoneInfo
    from datetime import datetime,timedelta
    zone=ZoneInfo('America/Santiago')
    # Find actual fallback, rather than assume a DST rule forever.
    utc=datetime(2026,4,1,tzinfo=timezone.utc)
    pairs=[]
    for h in range(24*14):
        dt=utc+timedelta(hours=h)
        nxt=dt+timedelta(hours=1)
        if dt.astimezone(zone).hour==nxt.astimezone(zone).hour and dt.astimezone(zone).date()==nxt.astimezone(zone).date():
            pairs=[dt,nxt];break
    assert pairs
    path=tmp_path/'e';path.write_bytes(sample(ts=pairs[0].isoformat())+sample(ts=pairs[1].isoformat()))
    db=EventStore(tmp_path/'i');db.ingest(path)
    data=db.series((pairs[0]-timedelta(hours=1)).isoformat(),(pairs[1]+timedelta(hours=1)).isoformat(),'America/Santiago','hour')
    nonzero=[row for row in data if row['operations']]
    assert len(nonzero)==2
    assert nonzero[0]['label']!=nonzero[1]['label']


def test_untrusted_paths_redacted_and_invalid_ip():
    assert 'token=SYNTHETIC' not in safe_path('/w?token=SYNTHETIC')
    assert '<script>' not in safe_path('/<script>?x=foo')
    assert '[oculto]' in safe_path('/token/SECRETVALUE')
    try:parse_line(sample(ip='bad ip'))
    except ValueError:pass
    else:raise AssertionError('must reject non-IP')
