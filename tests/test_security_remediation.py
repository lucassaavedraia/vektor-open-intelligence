import json
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace
import pytest
from vektor_dashboard.cli import main
from vektor_dashboard.store import EventStore
from test_hardening import setup

@pytest.mark.parametrize("status,body,expected", [
    (200, b'{"mode":"live"}', 0),
    (302, b'', 1),
    (200, b'x' * 65537, 1),
    (200, b'not json', 1),
])
def test_status_local_only(tmp_path, monkeypatch, capsys, status, body, expected):
    root, _, cfg = setup(tmp_path)
    calls = []
    class FakeConnection:
        def __init__(self, host, port, timeout):
            assert (host,port,timeout)==('127.0.0.1',cfg.port,3)
        def request(self, method, path):
            calls.append((method,path))
        def getresponse(self):
            return SimpleNamespace(status=status,read=lambda limit:body[:limit])
        def close(self):
            calls.append('closed')
    monkeypatch.setattr('http.client.HTTPConnection',FakeConnection)
    assert main(['--home',str(root),'status']) == expected
    assert calls == [('GET','/api/vektor/v1/auth/session'),'closed']
    if expected==0:
        assert json.loads(capsys.readouterr().out)=={'mode':'live'}

def test_event_filter_is_data_not_sql(tmp_path):
    root, source, cfg = setup(tmp_path)
    store=EventStore(cfg.index_path)
    store.ingest(source,spec=cfg.sources[0])
    now=datetime.now(timezone.utc)
    a=(now-timedelta(days=1)).isoformat()
    b=(now+timedelta(days=1)).isoformat()
    assert len(store.events(a,b,None,None,10,None,source_id='one')['items'])==1
    assert store.events(a,b,None,None,10,None,source_id="one' OR 1=1 --")['items']==[]
    assert store.overall()==1
