import hashlib, json, os, sqlite3, time
from datetime import datetime,timezone
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from vektor_dashboard.api import create_app,PREFIX
from vektor_dashboard.cli import write_new
from vektor_dashboard.credentials import Credentials
from vektor_dashboard.settings import Config,Settings,SourceConfig
from vektor_dashboard.security import hash_password
from vektor_dashboard.lifecycle import backup_index,restore_index,instance_lock,sha256
from vektor_dashboard.store import EventStore
from vektor_dashboard.connectors import Source
from vektor_dashboard.stream import LiveJournal
from vektor_dashboard.geo import GeoStore

PW='fixture-only-password-20'
def setup(tmp_path):
    root=tmp_path/'app';root.mkdir(mode=0o700);source=tmp_path/'source.jsonl'
    source.write_text(json.dumps({'event_id':'sample-1','processed_at':datetime.now(timezone.utc).isoformat(),'source_ip':'192.0.2.5','categories':['SCANNER']})+'\n')
    write_new(root/'config.json',Config(sources=[SourceConfig(id='one',type='jsonl',path=str(source))]).model_dump_json());write_new(root/'password.hash',hash_password(PW))
    return root,source,Settings.from_root(root)

def login(c,user):
    return c.post(PREFIX+'/auth/login',json={'username':user,'password':PW})

def test_users_roles_and_invalidation(tmp_path):
    root,source,cfg=setup(tmp_path);a=Credentials(root)
    for role in ('viewer','analyst','operator'):a.user_set(role,PW,role)
    app=create_app(cfg)
    for role in ('admin','viewer','analyst','operator'):
        c=TestClient(app,base_url='http://localhost');r=login(c,role);assert r.status_code==200
        assert c.get(PREFIX+'/overview').status_code==200
        assert c.get(PREFIX+'/events').status_code==(403 if role=='viewer' else 200)
        if role=='viewer':assert c.get(PREFIX+'/overview').json()['data']['top_ips']==[]
        assert c.get(PREFIX+'/auth/audit').status_code==(200 if role=='admin' else 403)
        if role=='analyst':
            a.user_disable(role);assert c.get(PREFIX+'/events').status_code==401
            assert login(c,role).status_code==401
    with pytest.raises(ValueError):a.user_disable('admin')
    assert a.login('admin',PW)[0]=='administrator'

def test_token_scope_expiry_revocation_without_restart(tmp_path):
    root,source,cfg=setup(tmp_path);a=Credentials(root)
    c=TestClient(create_app(cfg),base_url='http://localhost')
    summary=a.issue('summary','summary',1).read_text().strip();detail=a.issue('detail','investigate',1).read_text().strip()
    h=lambda s:{'Authorization':'Bearer '+s}
    assert c.get(PREFIX+'/overview',headers=h(summary)).status_code==200
    assert c.get(PREFIX+'/events',headers=h(summary)).status_code==403
    assert c.get(PREFIX+'/events',headers=h(detail)).status_code==200
    assert c.get(PREFIX+'/auth/audit',headers=h(detail)).status_code==403
    a.revoke('detail');assert c.get(PREFIX+'/events',headers=h(detail)).status_code==401
    with a.connect() as db:db.execute('UPDATE tokens SET expires=? WHERE name=?',(time.time()-1,'summary'))
    assert c.get(PREFIX+'/overview',headers=h(summary)).status_code==401
    with pytest.raises(ValueError):a.issue('../unsafe','investigate',1)
    assert not (tmp_path/'unsafe.token').exists()

def test_legacy_revocation_survives_restart(tmp_path):
    root,_,_=setup(tmp_path);write_new(root/'mcp.hash',hashlib.sha256(b'old-test-token').hexdigest());a=Credentials(root);assert a.token('old-test-token')=='investigate';a.revoke('default');assert Credentials(root).token('old-test-token') is None

def test_index_backup_restore_and_cursor_rotation(tmp_path):
    root,source,cfg=setup(tmp_path);db=EventStore(cfg.index_path);spec=cfg.sources[0];db.ingest(source,spec=spec);j=LiveJournal(db,GeoStore(db,'live'));cursor=j.cursor(j.head());dest=tmp_path/'backup.sqlite3';digest=backup_index(cfg.index_path,dest)
    with source.open('a') as f:f.write(json.dumps({'event_id':'sample-2','processed_at':datetime.now(timezone.utc).isoformat(),'source_ip':'192.0.2.5'})+'\n')
    db.ingest(source,spec=spec);assert db.overall()==2
    with pytest.raises(ValueError):restore_index(dest,cfg.index_path,'0'*64)
    assert db.overall()==2
    with instance_lock(root):
        with pytest.raises(ValueError):
            with instance_lock(root):pass
        previous=restore_index(dest,cfg.index_path,digest)
    assert previous.is_file() and EventStore(previous).overall()==2
    restored=EventStore(cfg.index_path);assert restored.overall()==1
    assert LiveJournal(restored,GeoStore(restored,'live')).parse(cursor) is None
    assert restored.ingest(source,spec=spec)['inserted']==1

def test_reject_index_hardlink_and_bad_record(tmp_path):
    root,source,cfg=setup(tmp_path)
    os.link(source,cfg.index_path)
    with pytest.raises(ValueError):Settings.from_root(root)
    cfg.index_path.unlink();db=EventStore(cfg.index_path)
    source.write_text('{"ts":123,"ip":"192.0.2.1","kinds":["SCANNER"],"count":1,"sample_path":"/"}\n')
    assert db.ingest(source,spec=Source('test','legacy',source))['invalid_new']==1

def test_sdk_explicit_plugin_validation(tmp_path,monkeypatch):
    import importlib.metadata
    from vektor_dashboard.connectors import SecurityConnector
    called=[]
    class Entry:
        def load(self):
            called.append(1)
            return lambda raw:{'event_id':'sdk','processed_at':datetime.now(timezone.utc).isoformat(),'source_ip':'192.0.2.5','sanitized_path':'/example?secret=hidden'}
    monkeypatch.setattr(importlib.metadata,'entry_points',lambda **kw:[Entry()] if kw['name']=='example' else [])
    s=Source('sdk','plugin:example',tmp_path/'input');s.path.write_text('test\n')
    store=EventStore(tmp_path/'index.sqlite3');assert store.ingest(s.path,spec=s)['inserted']==1 and called==[1]
    assert store.ingest(s.path,spec=s)['inserted']==0
    with pytest.raises(ValueError):SecurityConnector(Source('sdk','plugin:missing',s.path))
