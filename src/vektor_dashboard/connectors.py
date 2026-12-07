"""Local, read-only connector contract. No network or executable rule expressions."""
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress, json, re
from urllib.parse import unquote
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field, field_validator
from .ingest import parse_line, safe_path, utc_iso, KINDS, MAX_LINE

TYPES = ('legacy','jsonl','apache','nginx','suricata','wazuh','auth')
# Independent illustrative defensive rules, not the private sentinel rules.
RULES = (
 ('web-sensitive-v1','SENSITIVE_FILE',r'(?:^|/)(?:\.env|\.git|passwd)(?:/|$)'),
 ('web-wp-v1','WP_PROBE',r'(?:^|/)(?:wp-login\.php|wp-admin|xmlrpc\.php)(?:/|$)'),
 ('web-traversal-v1','PATH_TRAVERSAL',r'(?:^|/)\.\.(?:/|$)'),
 ('web-scan-v1','SCANNER',r'(?:^|/)(?:phpmyadmin|server-status)(?:/|$)'),
)
class CanonicalEvent(BaseModel):
    model_config=ConfigDict(extra='forbid')
    schema_version: str = '1.0'
    event_id: str = Field(min_length=1,max_length=128)
    processed_at: str
    observed_at: str|None = None
    source_ip: str
    categories: list[str] = Field(default_factory=list,max_length=7)
    finding_count: int = Field(default=0,ge=0,le=10_000_000)
    sanitized_path: str = Field(default='',max_length=4096)
    @field_validator('schema_version')
    @classmethod
    def schema(cls,v):
        if v!='1.0': raise ValueError('Unsupported schema')
        return v
    @field_validator('source_ip')
    @classmethod
    def address(cls,v): return str(ipaddress.ip_address(v))
    @field_validator('processed_at','observed_at')
    @classmethod
    def timestamp(cls,v): return utc_iso(v) if v is not None else None
    @field_validator('categories')
    @classmethod
    def kinds(cls,v):
        if any(k not in KINDS for k in v): raise ValueError('Unknown category')
        return list(dict.fromkeys(v))

@dataclass(frozen=True)
class Source:
    id: str
    type: str
    path: Path
    target_id: str|None = None

@dataclass(frozen=True)
class Normalized:
    ts: str
    ip: str
    kinds: tuple
    count: int
    path: str
    observed_at: str|None=None
    external_id: str|None=None
    action: str='none'
    event_type: str='observation'

ACCESS=re.compile(r'^(\S+) \S+ \S+ \[([^\]]{1,64})\] "[A-Z]+ ([^" ]{1,4096}) HTTP/[^" ]+" (\d{3}) (?:\d+|-)(?: |$)')
AUTH=re.compile(r'^(\S+) .*?sshd(?:\[\d+\])?: Failed password for (?:invalid user )?\S+ from (\S+) port \d+\b')

def web_rules(path):
    path=unquote(path[:4096]).split('?',1)[0].lower()
    return tuple(k for _,k,pattern in RULES if re.search(pattern,path))

class SecurityConnector:
    version='1.0'
    def __init__(self,source):
        self.source=source; self.plugin=None
        if source.type.startswith('plugin:'):
            from importlib.metadata import entry_points
            name=source.type.split(':',1)[1]
            entries=list(entry_points(group='vektor.connectors.v1',name=name))
            if len(entries)!=1: raise ValueError('Plugin missing or ambiguous; explicitly install the trusted connector')
            self.plugin=entries[0].load()
            if not callable(self.plugin):raise ValueError('Plugin must be callable')
    def normalize(self,raw):
        if len(raw)>MAX_LINE: raise ValueError('Oversized')
        kind=self.source.type
        if self.plugin is not None:
            c=CanonicalEvent.model_validate(self.plugin(raw))
            return Normalized(c.processed_at,c.source_ip,tuple(c.categories),c.finding_count,safe_path(c.sanitized_path),c.observed_at,c.event_id)
        if kind=='legacy':
            ts,ip,kinds,count,path=parse_line(raw)
            return Normalized(ts,ip,kinds,count,path,action='legacy_block_recorded',event_type='legacy_operation')
        if kind=='jsonl':
            c=CanonicalEvent.model_validate_json(raw)
            return Normalized(c.processed_at,c.source_ip,tuple(c.categories),c.finding_count,safe_path(c.sanitized_path),c.observed_at,c.event_id)
        now=utc_iso(datetime.now(timezone.utc).isoformat())
        if kind in ('apache','nginx'):
            m=ACCESS.match(raw.decode())
            if not m: raise ValueError('Unsupported access log format')
            ip,stamp,path,status=m.groups(); observed=utc_iso(datetime.strptime(stamp,'%d/%b/%Y:%H:%M:%S %z').isoformat()); kinds=web_rules(path)
            return Normalized(observed,str(ipaddress.ip_address(ip)),kinds,len(kinds),safe_path(path),observed,event_type='rule_match' if kinds else 'http_observation')
        if kind=='auth':
            m=AUTH.match(raw.decode())
            if not m: raise ValueError('Unsupported auth record')
            observed=utc_iso(m[1]); return Normalized(observed,str(ipaddress.ip_address(m[2])),(),1,'[authentication failure]',observed,event_type='auth_failure')
        obj=json.loads(raw)
        if not isinstance(obj,dict):raise ValueError('Expected object')
        if kind=='suricata':
            observed=utc_iso(obj['timestamp']); ip=str(ipaddress.ip_address(obj['src_ip'])); alert=obj.get('event_type')=='alert'
        elif kind=='wazuh':
            observed=utc_iso(obj['timestamp']); ip=str(ipaddress.ip_address(obj['data']['srcip'])); alert=True
        else: raise ValueError('Unsupported source')
        return Normalized(observed,ip,(),int(alert),'[external security observation]',observed,event_type='external_alert' if alert else 'observation')
