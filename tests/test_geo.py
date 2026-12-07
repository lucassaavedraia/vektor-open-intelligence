from test_api import setup_client, login
from vektor_dashboard.api import PREFIX
from vektor_dashboard.geo import classify, Resolver, GeoStore
import json

def test_ip_classification():
    for ip,expected in [('203.0.113.10','documentation'),('2001:db8::3','documentation'),('127.0.0.1','loopback'),('10.0.0.14','private_or_non_global'),('8.8.8.8','public'),('2606:4700::1','public'),('x','invalid'),('224.0.0.1','multicast')]: assert classify(ip)==expected

def test_no_real_geo_for_demo_ip():
    assert Resolver('live',{}).resolve('203.0.113.10')['latitude'] is None
    assert Resolver('live',{}).resolve('8.8.8.8')['status']=='geoip_not_configured'
    assert Resolver('demo').resolve('203.0.113.10')['status']=='synthetic'

def test_geo_routes(tmp_path):
    c,a=setup_client(tmp_path); p=PREFIX+'/geo'
    for route in ['/overview','/status','/ip/203.0.113.10']: assert c.get(p+route).status_code==401
    login(c); d=c.get(p+'/overview').json()['data']; assert d['geo_status']=='demo'; assert d['summary']['countries']==8; assert d['summary']['coverage_pct']==100; assert sum(x['operations'] for x in d['countries'])==d['summary']['operations']; assert d['target']
    us=c.get(p+'/overview',params={'country':'US'}).json()['data']; assert us['summary']['countries']==1; assert all(x['country_code']=='US' for x in us['events']); assert us['summary']['operations']<d['summary']['operations']
    assert c.get(p+'/overview',params={'bbox':'-180,-90,-100,90'}).json()['data']['points']
    assert c.get(p+'/overview',params={'bbox':'x'}).status_code==400
    assert c.get(p+'/overview',params={'country':"US'"}).status_code==400
    assert c.get(p+'/overview',params={'kind':'x'}).status_code==400
    assert c.get(p+'/overview',params={'limit':9999}).status_code==422
    assert c.get(p+'/ip/203.0.113.10').json()['data']['in_historical_inventory'] is True
    assert c.get(p+'/ip/8.8.8.8').status_code==404
    assert a.state.geo.enrich()==0

def test_live_missing_geo_and_no_demo_leak(tmp_path,monkeypatch):
    c,a=setup_client(tmp_path,mode='live'); cfg=a.state.settings; cfg.events_path.write_text(json.dumps({'ts':'2026-12-01T10:00:00Z','ip':'203.0.113.10','kinds':['SCANNER'],'count':1,'sample_path':'/'})+'\n'); login(c)
    a.state.store.ingest(cfg.events_path); a.state.geo.enrich(); d=c.get(PREFIX+'/geo/overview',params={'from':'2026-11-30T00:00:00Z','to':'2026-12-02T00:00:00Z'}).json()['data']; assert d['geo_status']=='geoip_not_configured'; assert d['summary']['operations']==1; assert d['points']==[]; assert d['target'] is None

def test_cache_version_invalidation(tmp_path):
    c,a=setup_client(tmp_path); login(c); c.get(PREFIX+'/geo/overview'); geo=a.state.geo; geo.resolver.version='demo-v2'; assert geo.enrich()==8; assert geo.enrich()==0

def test_live_mmdb_contract_mocked(tmp_path,monkeypatch):
    import sys,types,time
    f=tmp_path/'city.mmdb'; f.write_bytes(b'mock-not-an-mmdb')
    class Reader:
        def metadata(self):return types.SimpleNamespace(database_type='GeoLite2-City',build_epoch=int(time.time()))
        def get(self,ip):return {'country':{'iso_code':'US','names':{'en':'United States'}},'continent':{'code':'NA'},'city':{'names':{'en':'Example city'}},'location':{'latitude':32.,'longitude':-100.,'accuracy_radius':150}}
        def close(self):pass
    monkeypatch.setitem(sys.modules,'maxminddb',types.SimpleNamespace(open_database=lambda path:Reader()))
    r=Resolver('live',{'city':str(f)}); assert r.available and r.version!='none'; d=r.resolve('8.8.8.8'); assert d['country_code']=='US' and d['accuracy_radius_km']==150 and d['status']=='resolved'; assert r.resolve('10.0.0.1')['latitude'] is None
    monkeypatch.setitem(sys.modules,'maxminddb',types.SimpleNamespace(open_database=lambda path:(_ for _ in ()).throw(ValueError('corrupt')))); bad=Resolver('live',{'city':str(f)}); assert not bad.available and bad.errors
