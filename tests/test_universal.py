import hashlib,json,os
from datetime import datetime,timezone
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from vektor_dashboard.settings import Config,Settings,SourceConfig,Target
from vektor_dashboard.cli import main,write_new
from vektor_dashboard.security import hash_password
from vektor_dashboard.api import create_app,PREFIX
from vektor_dashboard.connectors import SecurityConnector,Source,CanonicalEvent
from vektor_dashboard.store import EventStore
NOW=datetime.now(timezone.utc)
TS=NOW.isoformat()
IP='192.0.2.123'

def row():return {'schema_version':'1.0','event_id':'synthetic-1','processed_at':TS,'source_ip':IP,'categories':['SCANNER'],'finding_count':1,'sanitized_path':'/test?token=HIDDEN'}

@pytest.mark.parametrize('kind,raw',[
 ('legacy',json.dumps({'ts':TS,'ip':IP,'kinds':['SCANNER'],'count':1,'sample_path':'/example'})),
 ('jsonl',json.dumps(row())),
 ('apache',f'{IP} - - [{NOW.strftime("%d/%b/%Y:%H:%M:%S %z")}] "GET /.env HTTP/1.1" 404 12'),
 ('nginx',f'{IP} - - [{NOW.strftime("%d/%b/%Y:%H:%M:%S %z")}] "GET /index HTTP/1.1" 200 12'),
 ('suricata',json.dumps({'timestamp':TS,'src_ip':IP,'event_type':'alert'})),
 ('wazuh',json.dumps({'timestamp':TS,'data':{'srcip':IP}})),
 ('auth',f'{TS} test sshd[7]: Failed password for invalid user demo from {IP} port 1234 ssh2'),
])
def test_connector(kind,raw,tmp_path):
    n=SecurityConnector(Source('test',kind,tmp_path/'file')).normalize(raw.encode());assert n.ip==IP;assert n.action==('legacy_block_recorded' if kind=='legacy' else 'none')
    if kind=='apache':assert n.kinds==('SENSITIVE_FILE',)
    if kind=='nginx':assert n.kinds==() and n.count==0

def test_multi_source_scope_and_mcp_token(tmp_path):
    root=tmp_path/'own';root.mkdir(mode=0o700); a=tmp_path/'a';b=tmp_path/'b'
    a.write_text(json.dumps(row())+'\n'+json.dumps(row())+'\n');b.write_text(json.dumps(row())+'\n')
    before=[hashlib.sha256(x.read_bytes()).hexdigest() for x in [a,b]]
    c=Config(sources=[SourceConfig(id='a',type='jsonl',path=str(a),target_id='one'),SourceConfig(id='b',type='jsonl',path=str(b),target_id='two')],targets=[Target(id='one',label='Test 1',latitude=0,longitude=20),Target(id='two',label='Test 2',latitude=0,longitude=40)])
    write_new(root/'config.json',c.model_dump_json());write_new(root/'password.hash',hash_password('test-fixture-not-real'));write_new(root/'mcp.hash',hashlib.sha256(b'synthetic-token').hexdigest())
    cfg=Settings.from_root(root);app=create_app(cfg); client=TestClient(app,base_url='http://localhost');p=PREFIX;h={'Authorization':'Bearer synthetic-token'}
    assert client.get(p+'/events').status_code==401
    assert client.get(p+'/events',headers=h).json()['data']['items'][0]['source_id'] in ('a','b')
    rows=client.get(p+'/events',headers=h).json()['data']['items'];assert len(rows)==2;assert all('HIDDEN' not in r['sample_path'] for r in rows)
    assert len(client.get(p+'/events',params={'source_id':'a'},headers=h).json()['data']['items'])==1
    d=client.get(p+'/geo/overview',params={'target_id':'two'},headers=h).json()['data'];assert d['summary']['operations']==1 and d['target']['id']=='two' and not d['points']
    assert client.get(p+'/geo/overview',headers=h).json()['data']['target'] is None
    assert client.get(p+'/diagnostics',headers=h).status_code==403
    assert client.post(p+'/auth/logout',headers=h).status_code==403
    assert client.get(p+'/events',headers={**h,'Host':'evil.invalid'}).status_code==400
    assert client.get(p+'/events',params={'source_id':'unknown'},headers=h).status_code==400
    assert app.state.store.overall()==2
    assert [hashlib.sha256(x.read_bytes()).hexdigest() for x in [a,b]]==before

def test_empty_install_unavailable_and_demo_separation(tmp_path,monkeypatch):
    root=tmp_path/'clean';monkeypatch.setattr('sys.stdin',__import__('io').StringIO('test-password-12345\n'))
    assert main(['--home',str(root),'init','--password-stdin'])==0
    cfg=Settings.from_root(root);client=TestClient(create_app(cfg),base_url='http://localhost');assert client.post(PREFIX+'/auth/login',json={'password':'test-password-12345'}).status_code==200
    assert client.get(PREFIX+'/overview').status_code==503
    assert main(['--home',str(root),'doctor'])==0
    with pytest.raises(ValueError):Config(mode='demo',sources=[SourceConfig(id='a',type='legacy',path='/test')])

def test_independent_checkpoints_and_restart(tmp_path):
    a=tmp_path/'a';b=tmp_path/'b';a.write_text(json.dumps(row())+'\n');b.write_text(json.dumps(row())+'\n');db=EventStore(tmp_path/'own.sqlite3')
    for id,path in [('a',a),('b',b)]:assert db.ingest(path,spec=Source(id,'jsonl',path))['inserted']==1
    db=EventStore(tmp_path/'own.sqlite3')
    for id,path in [('a',a),('b',b)]:assert db.ingest(path,spec=Source(id,'jsonl',path))['inserted']==0
    assert db.overall()==2
