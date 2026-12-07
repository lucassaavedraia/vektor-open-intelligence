"""Private, durable local identities. CLI administration is the OS-owner trust boundary."""
import hashlib, os, re, secrets, sqlite3, time
from contextlib import contextmanager
from pathlib import Path
from .security import hash_password, verify_password
from .settings import private_read

ROLES = ('viewer', 'analyst', 'operator', 'administrator')
SCOPES = ('summary', 'investigate')

def name_check(name):
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', name):
        raise ValueError('Invalid identity name')
    return name

def token_path(root, name):
    name_check(name)
    return root / ('mcp.token' if name == 'default' else f'mcp-{name}.token')

class Credentials:
    def __init__(self, root):
        self.root = Path(root)
        self.path = self.root / 'credentials.sqlite3'
        if self.path.is_symlink() or (self.path.exists() and self.path.stat().st_nlink!=1): raise ValueError('Invalid credential store')
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
        except FileExistsError: pass
        if os.name != 'nt' and self.path.stat().st_mode & 0o077: raise ValueError('Credential store not private')
        with self.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, revision INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS tokens(name TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, scope TEXT NOT NULL, expires REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS auth_meta(key TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, at REAL NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL);''')
            db.execute('BEGIN IMMEDIATE')
            if not db.execute("SELECT 1 FROM auth_meta WHERE key='imported'").fetchone():
                password=private_read(self.root/'password.hash')
                if password: db.execute('INSERT INTO users(name,password,role) VALUES (?,?,?)',('admin',password,'administrator'))
                legacy=private_read(self.root/'mcp.hash')
                if legacy: db.execute('INSERT INTO tokens VALUES (?,?,?,?,1)',('default',legacy,'investigate',time.time()+86400*30))
                db.execute("INSERT INTO auth_meta VALUES ('imported')")
    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.path,timeout=5)
        db.row_factory=sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback();raise
        finally: db.close()
    def audit(self,db,action,subject):
        db.execute('INSERT INTO audit(at,action,subject) VALUES (?,?,?)',(time.time(),action,subject))
    def login(self,name,password):
        with self.connect() as db:
            row=db.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
        if row and row['active'] and verify_password(password,row['password']):
            with self.connect() as db:self.audit(db,'login',name)
            return row['role'],row['revision']
        # Equalize most of the password hashing cost for unknown/disabled accounts.
        if not row or not row['active']: hashlib.pbkdf2_hmac('sha256',password.encode(),b'vektor-invalid-user',310000)
        with self.connect() as db: self.audit(db,'login_failed','unknown_or_invalid')
        return None
    def session_valid(self,name,role,revision):
        with self.connect() as db:
            return bool(db.execute('SELECT 1 FROM users WHERE name=? AND role=? AND revision=? AND active=1',(name,role,revision)).fetchone())
    def user_set(self,name,password,role):
        name_check(name)
        if role not in ROLES: raise ValueError('Invalid role')
        hashed=hash_password(password)
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO users(name,password,role) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET password=excluded.password,role=excluded.role,active=1,revision=users.revision+1',(name,hashed,role))
            if not db.execute("SELECT 1 FROM users WHERE role='administrator' AND active=1").fetchone(): raise ValueError('At least one administrator required')
            self.audit(db,'user_set',name)
    def user_disable(self,name):
        name_check(name)
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('UPDATE users SET active=0,revision=revision+1 WHERE name=?',(name,)).rowcount: raise ValueError('Unknown user')
            if not db.execute("SELECT 1 FROM users WHERE role='administrator' AND active=1").fetchone(): raise ValueError('Cannot disable last administrator')
            self.audit(db,'user_disabled',name)
    def users(self):
        with self.connect() as db: return [dict(r) for r in db.execute('SELECT name,role,active FROM users ORDER BY name')]
    def issue(self,name,scope,days):
        name_check(name)
        if scope not in SCOPES or not 1<=days<=365: raise ValueError('Invalid scope or TTL')
        token=secrets.token_urlsafe(32); path=token_path(self.root,name)
        # A new name is required after revocation: no silent credential overwrite.
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM tokens WHERE name=?',(name,)).fetchone(): raise ValueError('Token name exists; choose a new name')
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            try:
                with os.fdopen(fd,'w') as f: f.write(token+'\n')
                db.execute('INSERT INTO tokens VALUES (?,?,?,?,1)',(name,hashlib.sha256(token.encode()).hexdigest(),scope,time.time()+days*86400))
                self.audit(db,'token_issued',name)
                db.commit()
            except Exception:
                path.unlink(missing_ok=True);raise
        return path
    def token(self,raw):
        if not raw or len(raw)>512:return None
        with self.connect() as db:
            row=db.execute('SELECT scope FROM tokens WHERE digest=? AND active=1 AND expires>?',(hashlib.sha256(raw.encode()).hexdigest(),time.time())).fetchone()
        return row['scope'] if row else None
    def revoke(self,name):
        name_check(name)
        with self.connect() as db:
            if not db.execute('UPDATE tokens SET active=0 WHERE name=?',(name,)).rowcount: raise ValueError('Unknown token')
            self.audit(db,'token_revoked',name)
    def tokens(self):
        with self.connect() as db: return [dict(r) for r in db.execute('SELECT name,scope,expires,active FROM tokens ORDER BY name')]
