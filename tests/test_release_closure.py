import json, os, time, subprocess, sys, secrets
from datetime import datetime,timezone,timedelta
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from vektor_dashboard.store import EventStore
from vektor_dashboard.geo import GeoStore
from vektor_dashboard.stream import LiveJournal
from vektor_dashboard.credentials import Credentials
from vektor_dashboard.lifecycle import backup_home,recover_home,managed_instance,stop_managed
from vektor_dashboard.api import create_app,PREFIX
from vektor_dashboard.security import SessionManager
from test_hardening import setup,PW,login

def test_retention_replay_floor_and_monotonic_head(tmp_path):
    root,source,cfg=setup(tmp_path); store=EventStore(cfg.index_path);spec=cfg.sources[0]
    old=datetime.now(timezone.utc)-timedelta(days=8); recent=datetime.now(timezone.utc)-timedelta(minutes=1)
    cutoff=(recent-timedelta(days=1)).isoformat()
    def row(n,ts):return json.dumps({'event_id':str(n),'processed_at':ts.isoformat(),'source_ip':'192.0.2.5','categories':['SCANNER']})+'\n'
    # Deleted rows need not be a sequence prefix.
    source.write_text(row(1,recent)+row(2,old));store.ingest(source,spec=spec)
    j=LiveJournal(store,GeoStore(store,'live'));assert j.head()==2
    assert store.retention(cutoff)['events']==1 and store.overall()==2
    assert store.retention(cutoff,apply=True)['events']==1
    assert store.overall()==1 and j.head()==2 and j.parse(j.cursor(1)) is None and j.parse(j.cursor(2))==2
    with source.open('a') as f:f.write(row(2,old)+row(3,recent))
    assert store.ingest(source,spec=spec)['inserted']==1
    assert j.head()==3 and store.overall()==2
    with pytest.raises(ValueError):store.retention(old.isoformat(),apply=True)
    assert store.retention(datetime.now(timezone.utc).isoformat(),apply=True)['events']==2
    assert store.overall()==0 and j.head()==3 and j.parse(j.cursor(2)) is None

def test_full_home_recovery_revokes_tokens(tmp_path):
    root,source,cfg=setup(tmp_path);store=EventStore(cfg.index_path);store.ingest(source,spec=cfg.sources[0]);j=LiveJournal(store,GeoStore(store,'live'));cursor=j.cursor(j.head())
    a=Credentials(root); token=a.issue('test','investigate',1).read_text().strip();a.user_set('analyst',PW,'analyst')
    backup=tmp_path/'backup';backup_home(root,backup);assert not list(backup.glob('*.token'))
    clone=tmp_path/'recovery';recover_home(backup,clone);b=Credentials(clone)
    assert b.token(token) is None and a.token(token)=='investigate' and b.login('analyst',PW)[0]=='analyst'
    clone_store=EventStore(clone/'index.sqlite3');assert clone_store.overall()==1
    assert LiveJournal(clone_store,GeoStore(clone_store,'live')).parse(cursor) is None
    with pytest.raises(ValueError):recover_home(backup,clone)
    (backup/'config.json').write_text('{}')
    with pytest.raises(ValueError):recover_home(backup,tmp_path/'corrupt')
    assert not (tmp_path/'corrupt').exists()

def test_origin_and_failed_login_audit(tmp_path):
    root,source,cfg=setup(tmp_path);c=TestClient(create_app(cfg),base_url='http://localhost')
    assert c.post(PREFIX+'/auth/login',json={'password':PW},headers={'Origin':'https://untrusted.example'}).status_code==403
    assert c.post(PREFIX+'/auth/login',json={'password':secrets.token_urlsafe(24)}).status_code==401
    assert login(c,'admin').status_code==200
    audit=c.get(PREFIX+'/auth/audit').json()['data'];assert 'login_failed' in str(audit)
    manager=SessionManager();assert all(manager.may_try('local') for _ in range(8));assert not manager.may_try('local')

def test_managed_stop_isolated_process(tmp_path):
    if not hasattr(os,'pidfd_open'):pytest.skip('Linux pidfd unavailable')
    root=tmp_path/'instance';root.mkdir(mode=0o700)
    assert stop_managed(root) is False
    script='from vektor_dashboard.lifecycle import managed_instance; from pathlib import Path; import time,sys;\nwith managed_instance(Path(sys.argv[1])):\n print("ready",flush=True); time.sleep(30)'
    p=subprocess.Popen([sys.executable,'-c',script,str(root)],stdout=subprocess.PIPE,text=True)
    try:
        assert p.stdout.readline().strip()=='ready'
        assert stop_managed(root) is True
        assert p.wait(timeout=5)!=0
        assert stop_managed(root) is False
    finally:
        if p.poll() is None:p.kill();p.wait()

def test_geo_snapshot_exact_cache_and_revision(tmp_path):
    root,source,cfg=setup(tmp_path);store=EventStore(cfg.index_path);store.ingest(source,spec=cfg.sources[0]);g=GeoStore(store,'live')
    args=('2000','2099','UTC');a=g.snapshot(*args);assert a['summary']['operations']==1
    assert a['timeline'][0]['operations']==1
    a['summary']['operations']=99
    assert g.snapshot(*args)['summary']['operations']==1
    assert g.enrich()==1
    assert g.snapshot(*args)['summary']['pending_ips']==0
    with source.open('a') as f:f.write(json.dumps({'event_id':'sample-2','processed_at':datetime.now(timezone.utc).isoformat(),'source_ip':'192.0.2.5','categories':['SCANNER']})+'\n')
    store.ingest(source,spec=cfg.sources[0]);b=g.snapshot(*args);assert b['summary']['operations']==2 and b['summary']['unique_ips']==1
    assert sum(x['operations'] for x in b['timeline'])==2
    store.retention(datetime.now(timezone.utc).isoformat(),apply=True);assert g.snapshot(*args)['summary']['operations']==0

def test_oversize_partial_never_parse_suffix(tmp_path):
    from vektor_dashboard.ingest import MAX_LINE
    root,source,cfg=setup(tmp_path);valid=source.read_bytes();source.write_bytes(b'x'*(MAX_LINE+1));s=EventStore(cfg.index_path)
    assert s.ingest(source,max_lines=1,spec=cfg.sources[0])['invalid_new']==1
    assert not s.ingest(source,spec=cfg.sources[0])['complete']
    with source.open('ab') as f:f.write(valid+valid)
    # The first suffix terminates the rejected line. Only the second is a record.
    result=EventStore(cfg.index_path).ingest(source,spec=cfg.sources[0]);assert result['inserted']==1 and result['invalid_new']==0
    assert s.overall()==1

def test_sensitive_alias_and_recovery_port(tmp_path):
    from vektor_dashboard.settings import Settings
    root,source,cfg=setup(tmp_path);source.unlink();os.link(root/'password.hash',source)
    with pytest.raises(ValueError):Settings.from_root(root)
    source.unlink()
