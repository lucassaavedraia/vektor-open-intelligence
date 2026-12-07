from __future__ import annotations
from dataclasses import dataclass
import os, json, re, stat
from pathlib import Path
from .connectors import Source,TYPES
from pydantic import BaseModel, ConfigDict, Field, model_validator
from typing import Literal
from platformdirs import user_data_dir

class SourceConfig(BaseModel):
    model_config=ConfigDict(extra='forbid')
    id: str=Field(pattern=r'^[a-zA-Z0-9_-]{1,64}$')
    type: str=Field(pattern=r'^(legacy|jsonl|apache|nginx|suricata|wazuh|auth|plugin:[a-zA-Z0-9_-]{1,64})$')
    path: str=Field(min_length=1,max_length=4096)
    target_id: str|None=None
class Target(BaseModel):
    model_config=ConfigDict(extra='forbid')
    id: str=Field(pattern=r'^[a-zA-Z0-9_-]{1,64}$')
    label: str=Field(min_length=1,max_length=80)
    latitude: float|None=Field(None,ge=-90,le=90)
    longitude: float|None=Field(None,ge=-180,le=180)
    @model_validator(mode='after')
    def pair(self):
        if (self.latitude is None)!=(self.longitude is None): raise ValueError('Coordinates must be paired')
        return self
class Config(BaseModel):
    model_config=ConfigDict(extra='forbid')
    version: Literal[1]=1
    mode: Literal['live','demo']='live'
    port: int=Field(8894,ge=1024,le=65535)
    sources: list[SourceConfig]=Field(default_factory=list,max_length=32)
    targets: list[Target]=Field(default_factory=list,max_length=32)
    geoip: dict[Literal['city','country','asn'],str]=Field(default_factory=dict)
    replay_max_events: int=Field(10000,ge=100,le=100000)
    @model_validator(mode='after')
    def valid(self):
        ids=[s.id for s in self.sources]; targets=[t.id for t in self.targets]
        if len(set(ids))!=len(ids) or len(set(targets))!=len(targets): raise ValueError('Duplicate IDs')
        if any(s.target_id and s.target_id not in targets for s in self.sources): raise ValueError('Unknown target')
        if self.mode=='demo' and self.sources: raise ValueError('Demo must not read real sources')
        return self

def root_dir(): return Path(os.getenv('VEKTOR_HOME',user_data_dir('vektor-open-intelligence',appauthor=False))).expanduser().resolve()
def read_config(root): return Config.model_validate_json((root/'config.json').read_bytes())
def private_read(path):
    if not path.exists(): return ''
    if path.is_symlink() or not path.is_file() or (os.name!='nt' and path.stat().st_mode & 0o077): raise ValueError('Secret file must be private')
    return path.read_text().strip()

@dataclass(frozen=True)
class Settings:
    mode: str
    events_path: Path
    state_path: Path
    log_path: Path
    index_path: Path
    password_hash: str
    cookie_secure: bool
    allow_systemd: bool
    role: str
    poll_seconds: int=45
    sources: tuple=()
    targets: tuple=()
    geo_paths: dict|None=None
    token_hash: str=''
    universal: bool=False
    port: int=8894
    replay_max_events: int=10000
    @classmethod
    def from_root(cls,root):
        if not root.is_dir() or (os.name!='nt' and root.stat().st_mode & 0o077):raise ValueError('Use private data directory (0700)')
        c=read_config(root)
        def source_path(p): return (root/Path(p).expanduser()).absolute()
        sources=tuple(Source(s.id,s.type,source_path(s.path),s.target_id) for s in c.sources)
        idx=root/('demo-index.sqlite3' if c.mode=='demo' else 'index.sqlite3')
        if len({s.path.resolve() for s in sources})!=len(sources): raise ValueError('Duplicate source files')
        if any(s.path.resolve().is_relative_to(root.resolve()) for s in sources):
            # Own directory may hold a deliberately configured input; never let it alias owned data.
            if any(s.path.resolve().is_relative_to(root.resolve()) and (s.path.resolve().name in {'index.sqlite3','demo-index.sqlite3','config.json','password.hash','mcp.hash','mcp.token','demo-blocks.jsonl'} or s.path.resolve().name.startswith(('index.sqlite3-','demo-index.sqlite3-','credentials.sqlite3','mcp-','pre-restore-')) or s.path.resolve().name in {'instance.lock','managed-process.json'}) for s in sources): raise ValueError('Source overlaps application data')
        for owned in (idx,root/'credentials.sqlite3',root/'demo-blocks.jsonl',root/'demo-state.json',root/'demo-log.txt',Path(str(idx)+'-wal'),Path(str(idx)+'-shm')):
            if owned.is_symlink() or (owned.exists() and (not owned.is_file() or owned.stat().st_nlink!=1)):raise ValueError('Unsafe owned file')
        sensitive=[idx,root/'credentials.sqlite3',root/'password.hash',root/'config.json',root/'mcp.hash',root/'mcp.token',root/'instance.lock',root/'managed-process.json',*root.glob('mcp-*.token')]
        sensitive.extend(Path(str(p)+suffix) for p in (idx,root/'credentials.sqlite3') for suffix in ('-wal','-shm','-journal'))
        if any(s.path.exists() and p.exists() and s.path.samefile(p) for s in sources for p in sensitive):raise ValueError('Source aliases application data')
        return cls(c.mode,root/'demo-blocks.jsonl',root/'demo-state.json',root/'demo-log.txt',idx,private_read(root/'password.hash'),False,False,'operator',sources=sources,targets=tuple(t.model_dump() for t in c.targets),geo_paths={k:str(source_path(v)) for k,v in c.geoip.items()},token_hash=private_read(root/'mcp.hash'),universal=True,port=c.port,replay_max_events=c.replay_max_events)
    @classmethod
    def from_env(cls): return cls.from_root(root_dir())
