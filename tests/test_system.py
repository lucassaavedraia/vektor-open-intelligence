from types import SimpleNamespace
from pathlib import Path
from vektor_dashboard.sources import systemd_read, read_logs, read_state, realtime_policy
from vektor_dashboard.security import verify_password,hash_password,SessionManager


def test_systemd_command_allowlisted_no_shell(monkeypatch):
    calls=[]
    def fake_run(argv,**kw):
        calls.append((argv,kw))
        return SimpleNamespace(returncode=0,stdout='ActiveState=active\nSubState=running\nActiveEnterTimestampMonotonic=100000\n',stderr='')
    monkeypatch.setattr('vektor_dashboard.sources.Path.is_file',lambda self: str(self)=='/usr/bin/systemctl')
    monkeypatch.setattr('vektor_dashboard.sources.subprocess.run',fake_run)
    monkeypatch.setattr('vektor_dashboard.sources.time.monotonic',lambda:100.0)
    assert systemd_read('vektor.service',True)['uptime_seconds']==99
    assert len(calls)==1
    assert calls[0][0][0]=='/usr/bin/systemctl'
    assert calls[0][1]['shell'] is False
    assert calls[0][1]['timeout']==3
    assert systemd_read('vektor.service;rm -rf /',True)['available'] is False
    assert len(calls)==1


def test_sanitized_logs_and_no_phone_or_payload(tmp_path):
    log=tmp_path/'log'
    log.write_text('2026-12-01 10:00:00,000 ERROR scan failed: passwd=secret123 https://private.site\n'
                  '2026-12-01 10:02:00,000 INFO scan ok, no findings\n'
                  '2026-12-01 10:03:00,000 INFO message to +56912345678 failed\n')
    d=read_logs(log)
    assert d['available'] and d['last_success']
    assert d['scan_errors']==1
    assert 'secret123' not in repr(d) and '+56912345678' not in repr(d)


def test_state_refuses_symlinks_and_realtime_policy_not_assumed(tmp_path):
    path=tmp_path/'real';path.write_text('{"blocked_ips":["203.0.113.5","not-an-ip"],"last_rebuilt":"2026-12-01"}')
    d=read_state(path)
    assert d['available'] and d['invalid_ips']==1
    link=tmp_path/'symlink';link.symlink_to(path)
    assert read_state(link)['available'] is False
    assert realtime_policy(tmp_path/'missing',True)['verified'] is False


def test_password_hash_sessions_expiry():
    digest=hash_password('twelve-chars-2026')
    assert verify_password('twelve-chars-2026',digest)
    assert not verify_password('different-password',digest)
    s=SessionManager();token,session=s.create('viewer')
    assert s.get(token).role=='viewer'
    s.revoke(token)
    assert s.get(token) is None
