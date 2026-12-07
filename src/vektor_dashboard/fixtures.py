"""Synthetic local fixtures only; never source data from a production host."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
from .settings import Settings
from .ingest import KINDS


def seed_demo(settings: Settings):
    if settings.mode != 'demo':
        raise RuntimeError('seed_demo requiere VEKTOR_MODE=demo')
    settings.index_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    ts = datetime.now(timezone.utc).replace(second=0,microsecond=0)
    ips = ['203.0.113.10','203.0.113.20','203.0.113.33','198.51.100.5','198.51.100.17','192.0.2.8','192.0.2.50','2001:db8::3']
    paths = ['/wp-login.php','/.env?token=SYNTHETIC-DO-NOT-DISPLAY','/admin', '/cgi-bin/bin/sh', '/etc/passwd', '/xmlrpc.php','/index.php?id=12&api_key=TEST']
    if not settings.events_path.exists():
        with settings.events_path.open('w',encoding='utf-8') as fp:
            for n in range(420):
                dt = ts - timedelta(hours=(419 - n) * 0.42)
                kind = KINDS[(n*7+n//9) % len(KINDS)]
                kinds = [kind] if n % 6 else [kind, KINDS[(n+3)%len(KINDS)]]
                fp.write(json.dumps({'ts':dt.isoformat(), 'ip':ips[(n*13+n//17)%len(ips)],
                   'kinds':list(dict.fromkeys(kinds)), 'count':1+(n*7)%12, 'sample_path':paths[n%len(paths)]},ensure_ascii=False)+'\n')
    if not settings.state_path.exists():
        settings.state_path.write_text(json.dumps({'blocked_ips':ips,'last_rebuilt':(ts-timedelta(hours=2)).isoformat()}),encoding='utf-8')
    if not settings.log_path.exists():
        lines = []
        for hours in range(2,-1,-1):
            dt = (ts - timedelta(hours=hours)).astimezone(ZoneInfo('America/Santiago'))
            lines.append(dt.strftime('%Y-%m-%d %H:%M:%S')+',000 INFO scan ok, no findings')
        settings.log_path.write_text('\n'.join(lines)+'\n',encoding='utf-8')
