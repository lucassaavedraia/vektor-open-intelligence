import asyncio,json
from datetime import datetime,timezone
from test_api import setup_client
from vektor_dashboard.security import SessionManager

def test_fresh_committed_event_and_revoke(tmp_path):
    c,a=setup_client(tmp_path,mode='live');cfg=a.state.settings;j=a.state.journal
    cfg.events_path.write_bytes(b'')
    a.state.store.ingest(cfg.events_path)
    sm=SessionManager();token,_=sm.create('operator')
    class Req:
        headers={}
        cookies={'vektor4_session':token}
        async def is_disconnected(self):return False
    async def run():
        g=j.response(Req(),sm).body_iterator
        assert 'event: ready' in await anext(g)
        cfg.events_path.write_text(json.dumps({'ts':datetime.now(timezone.utc).isoformat(),'ip':'8.8.8.8','kinds':['SCANNER'],'count':1,'sample_path':'/x'})+'\n')
        a.state.store.ingest(cfg.events_path)
        f=await anext(g);assert 'event: observation' in f and '"fresh":true' in f and '"latitude":null' in f
        sm.revoke(token)
        await g.aclose();assert j.clients==0
    asyncio.run(run())
