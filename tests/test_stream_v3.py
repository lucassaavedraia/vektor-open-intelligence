import asyncio
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from test_api import setup_client, login
from vektor_dashboard.api import PREFIX
from vektor_dashboard.security import SessionManager
from vektor_dashboard.stream import LiveJournal


def test_seq_persists_and_geo_join(tmp_path):
    c,a=setup_client(tmp_path); login(c); c.get(PREFIX+'/geo/overview')
    j=a.state.journal; head=j.head(); assert head==420
    cursor=j.cursor(head-2); assert j.parse(cursor)==head-2
    assert j.parse('bad:1') is None and j.parse(j.cursor(head+1)) is None
    assert LiveJournal(a.state.store,a.state.geo).parse(cursor)==head-2
    rows=j.batch(head-2); assert len(rows)==2 and rows[0]['seq']<rows[1]['seq']
    assert all(r['latitude'] is not None and r['id'] for r in rows)
    assert j.batch(head)==[]


def test_stream_auth_and_demo_isolation(tmp_path):
    c,a=setup_client(tmp_path)
    assert c.get(PREFIX+'/stream/events').status_code==401
    login(c); assert c.get(PREFIX+'/stream/events').status_code==503


def test_sse_resume_and_expiration(tmp_path):
    c,a=setup_client(tmp_path);login(c);c.get(PREFIX+'/geo/overview');j=a.state.journal
    sm=SessionManager(); token,_=sm.create('operator');head=j.head()
    class Req:
        headers={'last-event-id':j.cursor(head-2)}
        cookies={'vektor4_session':token}
        async def is_disconnected(self):return False
    async def run():
        response=j.response(Req(),sm);g=response.body_iterator
        first=await anext(g); assert 'event: ready' in first
        second=await anext(g); assert 'event: observation' in second and '"fresh":false' in second
        sm.revoke(token)
        await g.aclose();assert j.clients==0
    asyncio.run(run())


def test_invalid_cursor_resync(tmp_path):
    c,a=setup_client(tmp_path);j=a.state.journal;sm=SessionManager();token,_=sm.create('operator')
    req=SimpleNamespace(headers={'last-event-id':'old:12'},cookies={'vektor4_session':token})
    async def run():
        g=j.response(req,sm).body_iterator
        assert 'resync_required' in await anext(g)
        await g.aclose();assert j.clients==0
    asyncio.run(run())


def test_live_collector_appends_without_browser(tmp_path,monkeypatch):
    from fastapi.testclient import TestClient
    from time import sleep,monotonic
    monkeypatch.setenv('VEKTOR_STREAM_COLLECTOR','true')
    c,a=setup_client(tmp_path,mode='live'); cfg=a.state.settings
    row={'ts':datetime.now(timezone.utc).isoformat(),'ip':'8.8.8.8','kinds':['SCANNER'],'count':1,'sample_path':'/'}
    cfg.events_path.write_text(json.dumps(row)+'\n')
    with TestClient(a) as client:
        end=monotonic()+8
        while a.state.journal.head()<1 and monotonic()<end:sleep(.1)
        assert a.state.journal.head()==1
        with cfg.events_path.open('a') as f:f.write(json.dumps(row)+'\n')
        end=monotonic()+8
        while a.state.journal.head()<2 and monotonic()<end:sleep(.1)
        assert a.state.journal.head()==2
        assert len(a.state.journal.batch(1))==1
