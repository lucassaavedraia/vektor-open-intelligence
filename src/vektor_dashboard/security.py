from __future__ import annotations
import base64
import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass

ITERATIONS = 310_000

def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError('La contraseña debe tener al menos 12 caracteres')
    salt = secrets.token_bytes(24)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, ITERATIONS)
    return f'pbkdf2_sha256${ITERATIONS}${base64.urlsafe_b64encode(salt).decode()}${base64.urlsafe_b64encode(digest).decode()}'

def verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt, digest = stored.split('$')
        rounds_int = int(rounds)
        if algo != 'pbkdf2_sha256' or not 200_000 <= rounds_int <= 1_000_000:
            return False
        actual = hashlib.pbkdf2_hmac('sha256', password.encode(), base64.urlsafe_b64decode(salt), rounds_int)
        return hmac.compare_digest(actual, base64.urlsafe_b64decode(digest))
    except (ValueError, TypeError, base64.binascii.Error):
        return False

@dataclass
class Session:
    role: str
    expires: float
    csrf: str
    username: str = ""
    revision: int = 0

class SessionManager:
    """Process-local sessions: a restart invalidates all tokens (intentional)."""
    def __init__(self, validator=None):
        self.validator = validator
        self._items: dict[str, Session] = {}
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.RLock()

    def may_try(self, peer: str) -> bool:
        with self._lock:
            now = time.time()
            self._failures[peer] = [x for x in self._failures.get(peer, []) if x >= now - 300]
            if len(self._failures[peer]) >= 8: return False
            # Reserve before expensive password hashing, preventing concurrent bypass.
            self._failures[peer].append(now)
            return True

    def failed(self, peer: str):
        with self._lock:
            pass  # Attempt already reserved atomically in may_try.

    def succeeded(self, peer):
        with self._lock:
            self._failures.pop(peer, None)

    def create(self, role: str, username="", revision=0) -> tuple[str, Session]:
        with self._lock:
            now = time.time()
            self._items = {k: v for k, v in self._items.items() if v.expires > now}
            token = secrets.token_urlsafe(32)
            session = Session(role, now + 8 * 3600, secrets.token_urlsafe(32), username, revision)
            self._items[hashlib.sha256(token.encode()).hexdigest()] = session
            return token, session

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        with self._lock:
            session = self._items.get(hashlib.sha256(token.encode()).hexdigest())
            return session if session and session.expires > time.time() and (not self.validator or self.validator(session.username,session.role,session.revision)) else None

    def revoke(self, token: str | None):
        if token:
            with self._lock:
                self._items.pop(hashlib.sha256(token.encode()).hexdigest(), None)
