import json
from fastapi.testclient import TestClient
from vektor_dashboard.api import create_app, PREFIX
from vektor_dashboard.settings import Settings
from vektor_dashboard.security import hash_password


def setup_client(tmp_path,mode='demo',role='operator'):
    data=tmp_path/'data'
    s=Settings(mode=mode,events_path=data/'events.jsonl',state_path=data/'state.json',
        log_path=data/'vektor.log',index_path=data/'index.sqlite3',password_hash=hash_password('fixture-password-2026'),
        cookie_secure=False,allow_systemd=False,role=role)
    app=create_app(s)
    client=TestClient(app)
    return client,app


def login(client):
    response=client.post(PREFIX+'/auth/login',json={'password':'fixture-password-2026'})
    assert response.status_code==200
    return response.json()['csrf']


def test_requires_login_every_route_and_no_mutation(tmp_path):
    client,app=setup_client(tmp_path)
    for path in ['/overview','/events','/blocked-ips','/health','/services','/categories','/series','/notification-policy','/diagnostics','/quality','/openapi.json']:
        assert client.get(PREFIX+path).status_code==401,path
    assert client.post(PREFIX+'/events',json={}).status_code==405
    csrf=login(client)
    assert client.get(PREFIX+'/health').status_code==200
    assert client.get(PREFIX+'/openapi.json').status_code==200
    assert client.cookies.get('vektor4_session') is not None
    assert client.post(PREFIX+'/auth/logout',headers={'X-VEKTOR-CSRF':'invalid'}).status_code==403
    assert client.post(PREFIX+'/auth/logout',headers={'X-VEKTOR-CSRF':csrf}).status_code==200
    assert client.get(PREFIX+'/overview').status_code==401


def test_data_routes_demo_semantics_and_pagination(tmp_path):
    client,app=setup_client(tmp_path)
    login(client)
    assert client.get(PREFIX+'/health').json()['data']['index']['rows_indexed']==420
    o=client.get(PREFIX+'/overview').json()
    assert o['ok'] and o['source']['mode']=='demo'
    assert 'ataques' not in str(o['data'].keys())
    assert o['data']['historical_inventory_ips']==8
    first=client.get(PREFIX+'/events',params={'limit':7}).json()['data']
    assert len(first['items'])==7 and first['next_cursor']
    second=client.get(PREFIX+'/events',params={'limit':7,'cursor':first['next_cursor']}).json()['data']
    assert not ({r['id'] for r in first['items']} & {r['id'] for r in second['items']})
    assert client.get(PREFIX+'/events',params={'cursor':first['next_cursor'],'kind':'WP_PROBE'}).status_code==400
    assert client.get(PREFIX+'/events',params={'cursor':'invalid'}).status_code==400
    cats=client.get(PREFIX+'/categories').json()['data']['items']
    assert len(cats)==7 and all('operations' in k for k in cats)
    assert client.get(PREFIX+'/blocked-ips',params={'limit':2}).json()['data']['next_cursor']
    assert client.get(PREFIX+'/quality').json()['data']['geolocation']['available'] is False
    assert client.get(PREFIX+'/notification-policy').json()['data']['daily']['verified'] is False


def test_bad_inputs_role_access_xss(tmp_path):
    client,app=setup_client(tmp_path,role='viewer');login(client)
    invalid=[{'ip':'a b'},{'kind':'INVENTED'},{'limit':201},{'from':'2025-01-01T00:00:00Z','to':'2026-12-01T00:00:00Z'},
             {'from':'2026-11-01T00:00:00','to':'2026-11-02T00:00:00Z'},{'tz':'Mars/Olympus'}]
    for p in invalid:assert client.get(PREFIX+'/events',params=p).status_code in (400,422),p
    assert client.get(PREFIX+'/diagnostics').status_code==403
    assert client.get(PREFIX+'/events').headers['Content-Security-Policy'].startswith("default-src 'none'")


def test_missing_source_not_silent_zero(tmp_path):
    client,app=setup_client(tmp_path,mode='live')
    login(client)
    assert client.get(PREFIX+'/overview').status_code==503
    assert client.get(PREFIX+'/quality').status_code==503


def test_live_mode_reads_only_fixture_sources_without_source_mutation(tmp_path,monkeypatch):
    from hashlib import sha256
    client,app=setup_client(tmp_path,mode='live')
    cfg=app.state.settings
    cfg.events_path.parent.mkdir(parents=True,exist_ok=True)
    cfg.events_path.write_text(json.dumps({'ts':'2026-12-01T10:00:00Z','ip':'203.0.113.15',
       'kinds':['RCE_PROBE'],'count':1,'sample_path':'/cgi-bin/bin/sh?password=should_not_leak'})+'\n')
    cfg.state_path.write_text(json.dumps({'blocked_ips':['203.0.113.15'],
        'last_rebuilt':'2026-12-01T10:00:00Z'}))
    cfg.log_path.write_text('2026-12-01 07:00:00,000 INFO scan ok, no findings\n')
    before={str(p):sha256(p.read_bytes()).hexdigest() for p in (cfg.events_path,cfg.state_path,cfg.log_path)}
    monkeypatch.setattr('vektor_dashboard.sources.subprocess.run',lambda *a,**kw:(_ for _ in ()).throw(AssertionError('should never spawn')))
    login(client)
    for route in ('/health','/overview','/events','/blocked-ips','/series','/categories','/quality','/services'):
        assert client.get(PREFIX+route).status_code==200,route
    body=client.get(PREFIX+'/events').json()
    # We query [from,to) and the date could be beyond default 7d later; explicit date validates redaction.
    data=client.get(PREFIX+'/events',params={'from':'2026-11-30T00:00:00Z','to':'2026-12-02T00:00:00Z'}).json()['data']['items']
    assert data and 'password=' not in data[0]['sample_path']
    after={str(p):sha256(p.read_bytes()).hexdigest() for p in (cfg.events_path,cfg.state_path,cfg.log_path)}
    assert before==after
