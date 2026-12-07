import json
from pathlib import Path
import pytest
from vektor_dashboard.store import EventStore


def event(i):
    return (json.dumps({'ts':f'2026-12-01T00:{i:02d}:00Z','ip':'203.0.113.10',
                        'kinds':['SQLI_HINT'],'count':2,'sample_path':'/x'})+'\n').encode()


def test_cursor_rejected_on_generation_change(tmp_path):
    src=tmp_path/'src';src.write_bytes(event(1)+event(2)+event(3))
    db=EventStore(tmp_path/'idx');db.ingest(src)
    a=db.events('2026-12-01','2026-12-02',None,None,1,None)
    assert a['next_cursor']
    new=tmp_path/'n';new.write_bytes(event(4));new.replace(src)
    db.ingest(src)
    with pytest.raises(ValueError):db.events('2026-12-01','2026-12-02',None,None,1,a['next_cursor'])


def test_missing_source_marks_unavailable_without_destroying_index(tmp_path):
    src=tmp_path/'src';src.write_bytes(event(1));db=EventStore(tmp_path/'idx')
    assert db.ingest(src)['available']
    src.unlink()
    assert db.ingest(src)['available'] is False
    assert db.overall()==1
    assert db.meta()['available']=='false'


def test_oversized_line_does_not_break_next_valid_row(tmp_path):
    src=tmp_path/'src';src.write_bytes(b'x'*80000+b'\n'+event(2))
    db=EventStore(tmp_path/'idx');result=db.ingest(src)
    assert result['complete'] and result['invalid_new']==1 and db.overall()==1
