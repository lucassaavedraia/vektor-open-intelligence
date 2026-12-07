from __future__ import annotations
import ipaddress
import json
import re
import subprocess  # nosec B404 - fixed systemd status command only
import time
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
from .ingest import safe_open, SourceUnavailable

LOG_PATTERN = re.compile(r'^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d{3} (INFO|WARNING|ERROR|CRITICAL) (.*)')


def read_state(path: Path):
    try:
        with safe_open(path) as source:
            raw = source.read(2_000_001)
            if len(raw) > 2_000_000:
                raise ValueError('Estado excesivo')
            payload = json.loads(raw)
        ips = payload['blocked_ips']
        if not isinstance(ips, list):
            raise ValueError('Formato de inventario inválido')
        valid = []
        for ip in ips:
            try:
                if not isinstance(ip, str):
                    raise ValueError('IP no string')
                valid.append(str(ipaddress.ip_address(ip)))
            except (ValueError, TypeError):
                continue
        last = payload.get('last_rebuilt')
        return {'available': True, 'ips': list(dict.fromkeys(valid)), 'invalid_ips': len(ips) - len(valid),
                'state_last_changed_at': last if isinstance(last, str) else None}
    except (SourceUnavailable, ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError):
        return {'available': False, 'ips': [], 'invalid_ips': None, 'state_last_changed_at': None}


def read_logs(path: Path, limit=50):
    try:
        with safe_open(path) as source:
            source.seek(0, 2)
            size = source.tell()
            source.seek(max(0, size - 512_000))
            raw = source.read(512_000).decode('utf-8', errors='replace')
    except SourceUnavailable:
        return {'available': False, 'items': [], 'last_cycle': None, 'last_success': None, 'scan_errors': None}
    lines = raw.splitlines()
    if size > 512_000 and lines:
        lines = lines[1:]
    items = []; last_cycle = None; last_success = None; errors = 0
    for line in lines:
        match = LOG_PATTERN.match(line)
        if not match:
            continue
        date, level, message = match.groups()
        dt = None
        try:
            # Historical log timestamps are naive host-local (not UTC).
            dt = datetime.strptime(date, '%Y-%m-%d %H:%M:%S').replace(tzinfo=ZoneInfo('America/Santiago')).astimezone(timezone.utc).isoformat().replace('+00:00','Z')
        except ValueError:
            pass
        if 'scan failed:' in message:
            kind, text = 'scan_error', 'Ciclo fallido — detalle técnico oculto'
            errors += 1
        elif 'scan ok, no findings' in message:
            kind, text = 'scan_ok', 'Ciclo terminado sin hallazgos detectados'
        elif 'findings repeated, no new block' in message:
            kind, text = 'scan_ok', 'Hallazgos repetidos; sin nueva operación registrada'
        elif re.search(r'findings=\d+\s+ips=\d+', message):
            kind, text = 'scan_ok', 'Ciclo completado con hallazgos'
        else:
            continue
        if dt:
            last_cycle = dt
            if kind == 'scan_ok':
                last_success = dt
        items.append({'ts': dt, 'level': level, 'kind': kind, 'message': text})
    return {'available': True,'items':items[-limit:][::-1], 'last_cycle':last_cycle, 'last_success':last_success, 'scan_errors':errors,
            'note':'Últimos 512 KB del log; no es recuento histórico de fallos'}

SAFE_UNIT_NAMES = ('vektor.service','vektor-daily-report.timer','vektor-hourly-report.timer','vektor-daily-report.service')
SAFE_PROPS = ('ActiveState','SubState','Result','ExecMainStatus','ActiveEnterTimestamp','NextElapseUSecRealtime','ExecMainExitTimestamp','ActiveEnterTimestampMonotonic')

def systemd_read(unit: str, enabled: bool):
    if not enabled or unit not in SAFE_UNIT_NAMES:
        return {'available': False, 'status': 'unavailable'}
    binary = next((str(p) for p in (Path('/usr/bin/systemctl'), Path('/bin/systemctl')) if p.is_file()), None)
    if binary is None:
        return {'available': False, 'status': 'unavailable'}
    argv = [binary, '--user', 'show', unit, '--no-pager', *[f'--property={prop}' for prop in SAFE_PROPS]]
    try:
        p = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=3, check=False)  # nosec B603 - absolute binary, allowlisted units and properties, no shell
        if p.returncode != 0:
            return {'available': False, 'status': 'unavailable'}
        vals = dict(line.split('=', 1) for line in p.stdout[:8192].splitlines() if '=' in line)
        try:
            monotonic_microseconds = int(vals.get('ActiveEnterTimestampMonotonic','0'))
            uptime_seconds = max(0,int(time.monotonic() - monotonic_microseconds/1_000_000)) if monotonic_microseconds>0 and vals.get('ActiveState')=='active' else None
        except (ValueError,AttributeError,OSError):
            uptime_seconds = None
        return {'available': True, 'status': vals.get('ActiveState','unknown'), 'substate':vals.get('SubState'),
                'uptime_seconds':uptime_seconds,
                'result':vals.get('Result'), 'exit_code':vals.get('ExecMainStatus'),
                'active_since_local':vals.get('ActiveEnterTimestamp') or None,
                'next_run_local':vals.get('NextElapseUSecRealtime') or None,
                'last_exit_local':vals.get('ExecMainExitTimestamp','ActiveEnterTimestampMonotonic') or None}
    except (OSError, subprocess.TimeoutExpired):
        return {'available': False, 'status': 'unavailable'}


def realtime_policy(drop_in: Path, enabled: bool):
    if not enabled:
        return {'verified':False, 'enabled':None}
    try:
        with safe_open(drop_in) as source:
            content = source.read(32768).decode('utf-8', errors='replace')
        # Read only this exact allowlisted key, never emit other Environment variables.
        m = re.findall(r'(?m)^\s*Environment=["\']?VEKTOR_REALTIME_ALERTS_ENABLED=(true|false)["\']?\s*$', content, re.I)
        if m:
            return {'verified':True,'enabled':m[-1].lower()=='true', 'basis':'configured_drop_in_not_process'}
    except SourceUnavailable:
        pass
    return {'verified':False,'enabled':None}
