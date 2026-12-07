from __future__ import annotations
import hashlib
import ipaddress
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

KINDS = ('SCANNER', 'SENSITIVE_FILE', 'WP_PROBE', 'RCE_PROBE', 'PATH_TRAVERSAL', 'SQLI_HINT', 'RCE_HINT')
MAX_LINE = 65_536

class SourceUnavailable(Exception):
    pass


def utc_iso(value: str) -> str:
    if not isinstance(value,str): raise ValueError('timestamp must be text')
    moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if moment.tzinfo is None:
        raise ValueError('timestamp naive')
    return moment.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def safe_path(path: object) -> str:
    """Display-only, never a URL; redact queries, fragments and control chars."""
    if not isinstance(path, str):
        return '[ruta no disponible]'
    path = re.sub(r'[\x00-\x1f\x7f]', ' ', path)
    if '?' in path or '#' in path:
        path = re.split(r'[?#]', path, maxsplit=1)[0] + '  [consulta/fragmento oculto]'
    path = re.sub(r'(?i)(password|token|api[_-]?key|secret|authorization)([/=:][^/\s]{2,})', r'\1=[oculto]', path)
    path = re.sub(r'(?<![A-Za-z0-9])[A-Za-z0-9_\-]{48,}(?![A-Za-z0-9])', '[segmento oculto]', path)
    # Markup is never rendered as HTML in frontend, and remove angle delimiters too.
    path = path.replace('<', '‹').replace('>', '›')
    return path[:220] + ('…' if len(path) > 220 else '')


def parse_line(raw: bytes):
    if len(raw) > MAX_LINE:
        raise ValueError('oversized')
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError('non-object')
    ts = utc_iso(obj['ts'])
    ip = str(ipaddress.ip_address(obj['ip']))
    kinds = obj['kinds']
    if not isinstance(kinds, list) or not kinds or len(kinds) > len(KINDS) or not all(isinstance(k, str) and k in KINDS for k in kinds):
        raise ValueError('unknown kinds')
    count = obj['count']
    if type(count) is not int or count < 1 or count > 10_000_000:
        raise ValueError('invalid count')
    if not isinstance(obj.get('sample_path'), str):
        raise ValueError('invalid path')
    return ts, ip, tuple(dict.fromkeys(kinds)), count, safe_path(obj['sample_path'])


def safe_open(path: Path):
    # Refuse symlinks. The paths are operator-configured; never HTTP arguments.
    flags = os.O_RDONLY | getattr(os,'O_NONBLOCK',0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(path, flags)
        result = os.fdopen(fd, 'rb')
        if not stat.S_ISREG(os.fstat(result.fileno()).st_mode):
            result.close()
            raise SourceUnavailable('Fuente no regular')
        return result
    except (OSError, ValueError) as exc:
        raise SourceUnavailable('Fuente no disponible') from exc


def first_line_signature(handle) -> str:
    pos = handle.tell()
    handle.seek(0)
    first = handle.readline(MAX_LINE + 1)
    handle.seek(pos)
    return hashlib.sha256(first).hexdigest() if first.endswith(b'\n') else 'incomplete'
