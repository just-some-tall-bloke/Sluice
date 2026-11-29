"""Local admin authentication with revocable, server-side sessions."""
from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import time

from werkzeug.security import check_password_hash, generate_password_hash


class Auth:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.database() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS admin (id INTEGER PRIMARY KEY CHECK(id=1), hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, csrf TEXT NOT NULL, authenticated INTEGER NOT NULL, expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS failures (source TEXT NOT NULL, stamp REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS failure_source ON failures(source,stamp);
            ''')
        os.chmod(self.path, 0o600)

    @contextmanager
    def database(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def setup(self, password):
        self.password_policy(password)
        with self.database() as db:
            if db.execute('SELECT 1 FROM admin').fetchone():
                return False
            db.execute('INSERT INTO admin VALUES(1,?)', (generate_password_hash(password, method='scrypt'),))
        return True

    @staticmethod
    def password_policy(password):
        if not isinstance(password, str) or not 12 <= len(password) <= 256 or '\0' in password:
            raise ValueError('Use a password with 12–256 characters')

    @staticmethod
    def digest(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def session(self, token):
        if not isinstance(token, str) or len(token) != 64:
            return None
        with self.database() as db:
            item = db.execute('SELECT * FROM sessions WHERE digest=? AND expires>?', (self.digest(token), time.time())).fetchone()
            return dict(item) if item else None

    def create(self, authenticated=False):
        token, csrf = secrets.token_hex(32), secrets.token_hex(32)
        now = time.time()
        with self.database() as db:
            db.execute('DELETE FROM sessions WHERE expires<=?', (now,))
            db.execute('DELETE FROM failures WHERE stamp<?', (now - 900,))
            if db.execute('SELECT count(*) FROM sessions').fetchone()[0] >= 5000:
                raise ValueError('Session capacity reached; try again later')
            db.execute('INSERT INTO sessions VALUES(?,?,?,?)', (self.digest(token), csrf, int(authenticated), now + (8 * 3600 if authenticated else 900)))
        return token, csrf

    def delete(self, token):
        with self.database() as db:
            db.execute('DELETE FROM sessions WHERE digest=?', (self.digest(token),))

    def login(self, username, password, source):
        now = time.time()
        source = hashlib.sha256(source.encode()).hexdigest()
        with self.database() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM failures WHERE stamp<?', (now - 900,))
            if db.execute('SELECT count(*) FROM failures WHERE source=?', (source,)).fetchone()[0] >= 8:
                return 'Too many attempts. Try again in 15 minutes.'
            row = db.execute('SELECT hash FROM admin WHERE id=1').fetchone()
            if not row:
                return 'Administrator setup is incomplete.'
            valid = check_password_hash(row['hash'], password if isinstance(password, str) and len(password) <= 256 else '')
            if not valid or not hmac.compare_digest(username.encode('utf-8') if isinstance(username, str) else b'', b'admin'):
                db.execute('INSERT INTO failures VALUES(?,?)', (source, now))
                return 'Username or password is incorrect.'
            db.execute('DELETE FROM failures WHERE source=?', (source,))
        return None

    def change_password(self, old, new):
        self.password_policy(new)
        with self.database() as db:
            row = db.execute('SELECT hash FROM admin WHERE id=1').fetchone()
            if not row or not isinstance(old, str) or len(old) > 256 or not check_password_hash(row['hash'], old):
                raise ValueError('Current password is incorrect')
            db.execute('UPDATE admin SET hash=? WHERE id=1', (generate_password_hash(new, method='scrypt'),))
            db.execute('DELETE FROM sessions')
