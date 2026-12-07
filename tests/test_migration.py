import sqlite3
from vektor_dashboard.store import EventStore


def test_migrate_prior_dashboard_index_only(tmp_path):
    path=tmp_path/'own.sqlite3'
    conn=sqlite3.connect(path)
    conn.executescript('''
      CREATE TABLE meta(key TEXT PRIMARY KEY,val TEXT NOT NULL);
      CREATE TABLE events(seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,ts TEXT NOT NULL,
         ip TEXT NOT NULL,kinds TEXT NOT NULL,finding_count INTEGER NOT NULL,sample_path TEXT NOT NULL);
      CREATE TABLE event_kinds(event_id TEXT NOT NULL,kind TEXT NOT NULL,PRIMARY KEY(event_id,kind));
      CREATE INDEX event_kinds_kind_idx ON event_kinds(kind,event_id);
      INSERT INTO events(id,ts,ip,kinds,finding_count,sample_path) VALUES('abc','2026-12-01T00:00:00.000000Z',
         '203.0.113.7','["SCANNER"]',1,'/x');
      INSERT INTO event_kinds(event_id,kind) VALUES('abc','SCANNER');
    ''')
    conn.close()
    db=EventStore(path)
    assert db.categories('2026-11-30','2026-12-02')[0]['operations']==1
    assert db.overall()==1
