"""Local instance locking and offline index restore. Linux/WSL supported."""
import os, sqlite3, tempfile, hashlib, json, uuid, stat
from contextlib import contextmanager, closing
from pathlib import Path

@contextmanager
def instance_lock(root):
    # Fail closed on platforms without flock until an equivalent is certified.
    import fcntl
    fd=os.open(Path(root)/'instance.lock',os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise ValueError('Unsafe instance lock')
        try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise ValueError('Stop this instance before offline maintenance') from None
        yield
    finally: os.close(fd)

def sha256(path):
    with open(path,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def validate_index(path):
    with closing(sqlite3.connect(Path(path).absolute().as_uri()+'?mode=ro',uri=True)) as db:
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok': raise ValueError('Invalid SQLite backup')
        if db.execute('PRAGMA user_version').fetchone()[0]!=3: raise ValueError('Unsupported index schema')
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {'events','meta','event_kinds'}<=tables: raise ValueError('Not a VEKTOR index')
        if db.execute('PRAGMA foreign_key_check').fetchone(): raise ValueError('Foreign key violation')

def backup_index(source,destination):
    source=Path(source);destination=Path(destination)
    if not source.is_file(): raise ValueError('No index available')
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
    try:
        with closing(sqlite3.connect(source.absolute().as_uri()+'?mode=ro',uri=True)) as src,closing(sqlite3.connect(destination)) as dst:
            src.backup(dst)
            dst.execute('PRAGMA journal_mode=DELETE')
        validate_index(destination)
        return sha256(destination)
    except Exception:destination.unlink(missing_ok=True);raise

def restore_index(source,destination,expected):
    source=Path(source);destination=Path(destination)
    if source.resolve()==destination.resolve():raise ValueError('Backup must be separate')
    if sha256(source)!=expected.lower():raise ValueError('Backup checksum mismatch')
    validate_index(source)
    if destination.is_symlink():raise ValueError('Unsafe index destination')
    fd,tmp=tempfile.mkstemp(prefix='.restore-',dir=destination.parent);os.close(fd);tmp=Path(tmp);tmp.unlink()
    previous=None
    try:
        backup_index(source,tmp)
        with closing(sqlite3.connect(tmp)) as db:
            db.execute('PRAGMA journal_mode=DELETE')
            db.execute('CREATE TABLE IF NOT EXISTS stream_meta(key TEXT PRIMARY KEY,val TEXT NOT NULL)')
            db.execute("INSERT OR REPLACE INTO stream_meta VALUES ('identity',?)",(uuid.uuid4().hex,));db.commit()
        if destination.exists():
            previous=destination.parent/('pre-restore-'+uuid.uuid4().hex+'.sqlite3')
            backup_index(destination,previous)
            with closing(sqlite3.connect(destination)) as db:
                if db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]:raise ValueError('Index busy')
                db.execute('PRAGMA journal_mode=DELETE')
        for suffix in ('-wal','-shm'):
            if Path(str(destination)+suffix).exists(): raise ValueError('Index has active sidecars; aborting restore')
        os.replace(tmp,destination)
        return previous
    finally:tmp.unlink(missing_ok=True)

# Recovery uses a new data home; existing installation is never overwritten.
def backup_home(root, destination):
    from .settings import Settings, read_config, private_read
    from .credentials import Credentials
    from contextlib import closing
    root=Path(root).resolve(); destination=Path(destination).absolute()
    if destination.resolve().is_relative_to(root): raise ValueError('Choose a separate backup directory')
    with instance_lock(root):
        cfg=Settings.from_root(root); c=read_config(root)
        if cfg.mode!='live':raise ValueError('Full backup is only supported for LIVE homes; demo is disposable')
        if any(s.path.resolve().is_relative_to(root) for s in cfg.sources): raise ValueError('Move source files outside the data home before backup')
        for item,spec in zip(c.sources,cfg.sources): item.path=str(spec.path)
        c.geoip=cfg.geo_paths or {}
        auth=Credentials(root)
        destination.mkdir(mode=0o700,parents=False,exist_ok=False)
        try:
            def write(name,text):
                fd=os.open(destination/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'w') as f:f.write(text)
            write('config.json',c.model_dump_json(indent=2))
            write('password.hash',private_read(root/'password.hash'))
            backup_index(cfg.index_path,destination/cfg.index_path.name)
            fd=os.open(destination/'credentials.sqlite3',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
            with closing(sqlite3.connect(auth.path.absolute().as_uri()+'?mode=ro',uri=True)) as src,closing(sqlite3.connect(destination/'credentials.sqlite3')) as dst:
                src.backup(dst)
                # No integration secrets or revived historical tokens in a recovery copy.
                dst.execute('UPDATE tokens SET active=0');dst.commit()
            files={p.name:sha256(p) for p in destination.iterdir()}
            write('manifest.json',json.dumps({'format':1,'mode':cfg.mode,'files':files},indent=2))
            with auth.connect() as db:auth.audit(db,'home_backup','local')
            return files
        except Exception:
            import shutil
            shutil.rmtree(destination);raise


def recover_home(source,destination,port=None):
    from .settings import Settings, Config
    from .credentials import Credentials
    import shutil
    source=Path(source).resolve();destination=Path(destination).absolute()
    if destination.exists() or destination.is_symlink() or destination.resolve().is_relative_to(source): raise ValueError('Recovery requires a new separate directory')
    manifest=json.loads((source/'manifest.json').read_text())
    if manifest.get('format')!=1 or manifest.get('mode')!='live':raise ValueError('Unsupported backup')
    index='demo-index.sqlite3' if manifest['mode']=='demo' else 'index.sqlite3'
    expected={'config.json','password.hash','credentials.sqlite3',index}
    if set(manifest['files'])!=expected:raise ValueError('Unexpected backup contents')
    for name,digest in manifest['files'].items():
        p=source/name
        if p.is_symlink() or not p.is_file() or sha256(p)!=digest:raise ValueError('Backup integrity failure')
    c=Config.model_validate_json((source/'config.json').read_bytes())
    if c.mode!=manifest['mode']:raise ValueError('Backup mode mismatch')
    if port is not None and not 1024<=port<=65535:raise ValueError('Invalid port')
    validate_index(source/index)
    with closing(sqlite3.connect((source/'credentials.sqlite3').as_uri()+'?mode=ro',uri=True)) as db:
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or not db.execute("SELECT 1 FROM users WHERE role='administrator' AND active=1").fetchone():raise ValueError('Invalid credentials backup')
    destination.mkdir(mode=0o700,parents=False,exist_ok=False)
    try:
        for name in expected:
            shutil.copyfile(source/name,destination/name);os.chmod(destination/name,0o600)
            if sha256(destination/name)!=manifest['files'][name]:raise ValueError('Backup changed during copy')
        with closing(sqlite3.connect(destination/index)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS stream_meta(key TEXT PRIMARY KEY,val TEXT NOT NULL)')
            db.execute("INSERT OR REPLACE INTO stream_meta VALUES ('identity',?)",(uuid.uuid4().hex,));db.commit()
        if port is not None:
            c.port=port
            (destination/'config.json').write_text(c.model_dump_json(indent=2))
        auth=Credentials(destination)
        with auth.connect() as db:
            db.execute('UPDATE tokens SET active=0');auth.audit(db,'home_recovered','local')
        Settings.from_root(destination)
        return destination
    except Exception:
        shutil.rmtree(destination);raise


def process_identity(pid):
    # Linux proc stat field 22, robust to spaces/parentheses in process name.
    return Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[19]

@contextmanager
def managed_instance(root):
    with instance_lock(root):
        marker=Path(root)/'managed-process.json'
        marker.unlink(missing_ok=True)
        fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'w') as f:json.dump({'pid':os.getpid(),'start':process_identity(os.getpid())},f)
        try:yield
        finally:marker.unlink(missing_ok=True)


def stop_managed(root):
    import signal
    # Fail closed where a PID file alone would not establish process identity.
    if not hasattr(os,'pidfd_open') or not hasattr(signal,'pidfd_send_signal'):raise ValueError('Use foreground Ctrl+C on this platform')
    try:
        with instance_lock(root):return False
    except ValueError:pass
    marker=json.loads((Path(root)/'managed-process.json').read_text())
    pid=int(marker['pid']);fd=os.pidfd_open(pid)
    try:
        if process_identity(pid)!=marker['start']:raise ValueError('Process identity mismatch')
        # A process holding the actual flock is required, not just a matching PID.
        lock_stat=(Path(root)/'instance.lock').stat()
        locks=Path('/proc/locks').read_text().splitlines()
        found=False
        for line in locks:
            fields=line.split()
            if len(fields)>=6 and fields[1]=='FLOCK' and fields[3]=='WRITE' and fields[4]==str(pid):
                major,minor,inode=fields[5].split(':')
                if (int(major,16),int(minor,16),int(inode))==(os.major(lock_stat.st_dev),os.minor(lock_stat.st_dev),lock_stat.st_ino):found=True
        if not found:raise ValueError('Managed lock ownership not verifiable; use Ctrl+C')
        signal.pidfd_send_signal(fd,signal.SIGTERM)
        return True
    finally:os.close(fd)
