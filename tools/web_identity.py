"""Private local identities for the management HTTP service.

Pass the opaque cookie token to every privileged method. ``authorize`` returns
only public user fields. Its read capabilities require the HTTP layer to redact
configuration/diagnostics; ``operate`` requires an explicit operator profile.
No method starts processes, contacts a network, or accepts transport credentials.
"""
from contextlib import contextmanager
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import threading
import time

CAP_READ = 'read'
CAP_DIAGNOSTICS = 'diagnostics'
CAP_OPERATE = 'operate'
CAP_MANAGE_USERS = 'manage_users'
CAP_MANAGE_SETTINGS = 'manage_settings'
CAP_DOWNLOAD_SUPPORT = 'download_support'
CAP_READ_AUDIT = 'read_audit'
CAPABILITIES = frozenset((CAP_READ, CAP_DIAGNOSTICS, CAP_OPERATE, CAP_MANAGE_USERS,
                          CAP_MANAGE_SETTINGS, CAP_DOWNLOAD_SUPPORT, CAP_READ_AUDIT))
ROLES = frozenset(('viewer', 'operator', 'admin'))
PROFILES = frozenset(('ai', 'cn', 'default'))
AUDIT_RETENTION_SECONDS = 90 * 86400
MAX_USERS = 1000
MAX_USER_SESSIONS = 20
_HASH_SLOTS = threading.BoundedSemaphore(2)
_HASH_PREFIX = 'scrypt$32768$8$3$'
_DUMMY_HASH = _HASH_PREFIX + '00'*16 + '$' + '00'*32
_ACTIONS = frozenset((
    'config', 'wizard-apply', 'egress-apply', 'domain-batch', 'set-xray-uri',
    'set-xray-json', 'rules-domain', 'rules-geosite', 'fix', 'refresh-nftsets',
    'refresh-cn-overrides', 'update-geosite', 'mss-calibrate', 'set-egress',
    'set-socks', 'set-ipsec', 'set-web-password', 'set-local-host',
    'set-update-time', 'add-domain', 'remove-domain', 'test-xray', 'restore',
    'backup', 'support-bundle', 'system-update', 'update-software', 'soak'))
_OUTCOMES = frozenset(('submitted', 'queued', 'preparing', 'applying', 'running',
                       'committed', 'rolled-back', 'recovery-required', 'succeeded',
                       'failed', 'denied', 'cancelled', 'completed', 'unknown'))


class IdentityError(ValueError):
    """Invalid input, unsafe local storage or a protected account transition."""


class AccessDenied(IdentityError):
    """The session is absent/expired or lacks the requested capability."""


def _password(value, creating=False):
    if not isinstance(value, str):
        raise IdentityError('invalid password')
    try:
        encoded = value.encode('utf-8')
    except UnicodeError as exc:
        raise IdentityError('invalid password') from exc
    if len(encoded) > 1024 or (creating and len(value) < 8):
        raise IdentityError('password must contain at least 8 characters and at most 1024 UTF-8 bytes')
    return encoded


def _derive(password, salt):
    if not _HASH_SLOTS.acquire(timeout=2):
        raise IdentityError('password hashing capacity is busy')
    try:
        # Fixed parameters prevent a stored or supplied record from selecting
        # arbitrary work. Two in-flight hashes cap process memory at 128 MiB.
        return hashlib.scrypt(password, salt=salt, n=32768, r=8, p=3,
                              maxmem=64*1024*1024, dklen=32)
    finally:
        _HASH_SLOTS.release()


def hash_password(password):
    encoded = _password(password, creating=True)
    salt = secrets.token_bytes(16)
    return _HASH_PREFIX + salt.hex() + '$' + _derive(encoded, salt).hex()


def verify_password(password, encoded):
    try:
        password = _password(password)
        if not isinstance(encoded, str) or not re.fullmatch(
                r'scrypt\$32768\$8\$3\$[a-f0-9]{32}\$[a-f0-9]{64}', encoded):
            return False
        _, _, _, _, salt, digest = encoded.split('$')
        return hmac.compare_digest(_derive(password, bytes.fromhex(salt)), bytes.fromhex(digest))
    except (IdentityError, ValueError):
        return False


def _username(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,31}', value):
        raise IdentityError('invalid username')
    return value.lower()


def _role_scopes(role, profiles):
    if not isinstance(role, str) or role not in ROLES or not isinstance(profiles, (list, tuple)):
        raise IdentityError('invalid role or profile scope')
    if any(not isinstance(profile, str) or profile not in PROFILES for profile in profiles):
        raise IdentityError('invalid profile scope')
    profiles = sorted(set(profiles))
    if (role == 'operator' and not profiles) or (role != 'operator' and profiles):
        raise IdentityError('operators require explicit profile scopes; other roles have no stored scopes')
    return role, profiles


def _token_digest(token):
    if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', token):
        return None
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def _public(row):
    return {'username': row['username'], 'role': row['role'],
            'profiles': json.loads(row['profiles']), 'disabled': bool(row['disabled'])}


class IdentityStore:
    def __init__(self, db_path, *, session_ttl=3600, clock=time.time):
        if isinstance(session_ttl, bool) or not isinstance(session_ttl, int) or not 1 <= session_ttl <= 3600:
            raise IdentityError('session TTL must be between 1 and 3600 seconds')
        self.path = Path(db_path).absolute()
        self.session_ttl = session_ttl
        self.clock = clock
        if self.path.parent.is_symlink():
            raise IdentityError('unsafe identity directory')
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._private(self.path.parent, directory=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        self._private(self.path)
        with self._db(write=True) as db:
            version = db.execute('PRAGMA user_version').fetchone()[0]
            if version not in (0, 1):
                raise IdentityError('unsupported identity schema')
            for statement in (
                "CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('viewer','operator','admin')), profiles TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1)), created_at REAL NOT NULL)",
                'CREATE TABLE IF NOT EXISTS sessions (digest TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE, created_at REAL NOT NULL, expires_at REAL NOT NULL)',
                'CREATE INDEX IF NOT EXISTS sessions_user ON sessions(username, created_at)',
                'CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, sampled_at REAL NOT NULL, actor TEXT NOT NULL, operation_id TEXT, action TEXT NOT NULL, profile TEXT, outcome TEXT NOT NULL, details TEXT NOT NULL)',
                'CREATE INDEX IF NOT EXISTS audit_operation ON audit(operation_id, id)',
                'CREATE INDEX IF NOT EXISTS audit_time ON audit(sampled_at)',
            ):
                db.execute(statement)
            db.execute('PRAGMA user_version=1')
            self._prune(db)

    @staticmethod
    def _private(path, directory=False):
        info = path.lstat()
        expected = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        if (not expected or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or (not directory and info.st_nlink != 1)):
            raise IdentityError('identity files must be private and owned by the current service user')

    @contextmanager
    def _db(self, write=False):
        self._private(self.path.parent, directory=True)
        self._private(self.path)
        db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True,
                             timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA foreign_keys=ON')
            db.execute('PRAGMA secure_delete=ON')
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _prune(self, db):
        now = self.clock()
        db.execute('DELETE FROM sessions WHERE expires_at<=?', (now,))
        db.execute('DELETE FROM audit WHERE sampled_at<=?', (now-AUDIT_RETENTION_SECONDS,))

    def has_users(self):
        with self._db() as db:
            return db.execute('SELECT 1 FROM users LIMIT 1').fetchone() is not None

    def is_initialized(self):
        """Existing users permanently disable the HTTP legacy-admin bootstrap."""
        return self.has_users()

    def _session(self, db, token):
        digest = _token_digest(token)
        if digest is None:
            return None
        row = db.execute('SELECT users.* FROM sessions JOIN users USING(username) WHERE digest=? AND expires_at>? AND disabled=0',
                         (digest, self.clock())).fetchone()
        return _public(row) if row else None

    def _authorize(self, db, token, capability, profile=None):
        user = self._session(db, token)
        if (not user or not isinstance(capability, str) or capability not in CAPABILITIES
                or (profile is not None and (not isinstance(profile, str) or profile not in PROFILES))):
            raise AccessDenied('session or capability is not authorized')
        if user['role'] == 'admin' or capability in (CAP_READ, CAP_DIAGNOSTICS):
            return user
        if capability == CAP_OPERATE and user['role'] == 'operator' and profile in user['profiles']:
            return user
        raise AccessDenied('role or profile scope is not authorized')

    def authenticate(self, token):
        with self._db() as db:
            return self._session(db, token)

    def authorize(self, token, capability, profile=None):
        with self._db() as db:
            return self._authorize(db, token, capability, profile)

    def _audit(self, db, actor, action, *, operation_id=None, profile=None, outcome='succeeded', details=None):
        db.execute('INSERT INTO audit(sampled_at,actor,operation_id,action,profile,outcome,details) VALUES(?,?,?,?,?,?,?)',
                   (self.clock(), actor, operation_id, action, profile, outcome,
                    json.dumps(details or {}, separators=(',', ':'))))

    def bootstrap_admin(self, username, password, *, console=False):
        """Trusted local console only; the caller must never expose this as an API route."""
        if console is not True:
            raise AccessDenied('initial administrator requires the local console')
        username = _username(username)
        digest = hash_password(password)
        with self._db(write=True) as db:
            if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                raise IdentityError('identity store is already initialized')
            db.execute("INSERT INTO users VALUES(?,?,?,'[]',0,?)", (username, digest, 'admin', self.clock()))
            self._audit(db, username, 'bootstrap')
        return {'username': username, 'role': 'admin', 'profiles': [], 'disabled': False}

    def reset_password_from_console(self, username, password, *, console=False):
        """Recover an existing active local account, without any legacy credential flow."""
        if console is not True:
            raise AccessDenied('password recovery requires the local console')
        username = _username(username)
        with self._db() as db:
            user = db.execute('SELECT * FROM users WHERE username=? AND disabled=0', (username,)).fetchone()
            if not user:
                raise IdentityError('password recovery requires an existing active account')
        digest = hash_password(password)
        with self._db(write=True) as db:
            # Recheck after hashing: a concurrent disable/delete must not be undone.
            user = db.execute('SELECT * FROM users WHERE username=? AND disabled=0', (username,)).fetchone()
            if not user:
                raise IdentityError('password recovery requires an existing active account')
            db.execute('UPDATE users SET password_hash=? WHERE username=?', (digest, username))
            db.execute('DELETE FROM sessions WHERE username=?', (username,))
            self._prune(db)
            self._audit(db, 'console:'+str(os.geteuid()), 'console-password-reset',
                        details={'target_username': username, 'changed_fields': ['password']})
            return _public(user)

    def login(self, username, password):
        try:
            username = _username(username)
        except IdentityError:
            return None
        with self._db() as db:
            row = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        checked_hash = row['password_hash'] if row else _DUMMY_HASH
        if not verify_password(password, checked_hash) or not row or row['disabled']:
            return None
        token = secrets.token_urlsafe(32)
        now = self.clock()
        with self._db(write=True) as db:
            current = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
            if not current or current['disabled'] or current['password_hash'] != checked_hash:
                return None
            self._prune(db)
            db.execute('DELETE FROM sessions WHERE username=? AND digest NOT IN (SELECT digest FROM sessions WHERE username=? ORDER BY created_at DESC, rowid DESC LIMIT ?)',
                       (username, username, MAX_USER_SESSIONS-1))
            db.execute('INSERT INTO sessions VALUES(?,?,?,?)', (_token_digest(token), username, now, now+self.session_ttl))
            self._audit(db, username, 'login')
            return {'token': token, 'expires_at': now+self.session_ttl, 'user': _public(current)}

    def logout(self, token):
        digest = _token_digest(token)
        if digest is None:
            return False
        with self._db(write=True) as db:
            user = self._session(db, token)
            deleted = db.execute('DELETE FROM sessions WHERE digest=?', (digest,)).rowcount
            if user:
                self._audit(db, user['username'], 'logout')
            return bool(deleted)

    def list_users(self, token):
        with self._db() as db:
            self._authorize(db, token, CAP_MANAGE_USERS)
            return [_public(row) for row in db.execute('SELECT * FROM users ORDER BY username LIMIT ?', (MAX_USERS,))]

    def create_user(self, token, username, password, role, profiles=()):
        username = _username(username)
        role, profiles = _role_scopes(role, profiles)
        # Reject before spending password-hash work on unauthorized requests.
        self.authorize(token, CAP_MANAGE_USERS)
        digest = hash_password(password)
        with self._db(write=True) as db:
            actor = self._authorize(db, token, CAP_MANAGE_USERS)
            if db.execute('SELECT count(*) FROM users').fetchone()[0] >= MAX_USERS:
                raise IdentityError('local account limit reached')
            try:
                db.execute('INSERT INTO users VALUES(?,?,?,?,0,?)',
                           (username, digest, role, json.dumps(profiles), self.clock()))
            except sqlite3.IntegrityError as exc:
                raise IdentityError('username already exists') from exc
            self._prune(db)
            self._audit(db, actor['username'], 'user-create', details={'target_username': username, 'role': role})
            return _public(db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone())

    def _last_admin(self, db, user):
        if user['role'] == 'admin' and not user['disabled']:
            count = db.execute("SELECT count(*) FROM users WHERE role='admin' AND disabled=0").fetchone()[0]
            if count <= 1:
                raise IdentityError('the last enabled administrator must remain available')

    def update_user(self, token, username, *, password=None, role=None, profiles=None, disabled=None):
        username = _username(username)
        self.authorize(token, CAP_MANAGE_USERS)
        digest = hash_password(password) if password is not None else None
        if disabled is not None and not isinstance(disabled, bool):
            raise IdentityError('disabled must be a boolean')
        with self._db(write=True) as db:
            actor = self._authorize(db, token, CAP_MANAGE_USERS)
            user = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
            if not user:
                raise IdentityError('unknown user')
            next_role = role if role is not None else user['role']
            next_profiles = profiles if profiles is not None else (json.loads(user['profiles']) if next_role == 'operator' else [])
            next_role, next_profiles = _role_scopes(next_role, next_profiles)
            next_disabled = bool(user['disabled']) if disabled is None else disabled
            if next_role != 'admin' or next_disabled:
                self._last_admin(db, user)
            db.execute('UPDATE users SET password_hash=?,role=?,profiles=?,disabled=? WHERE username=?',
                       (digest or user['password_hash'], next_role, json.dumps(next_profiles), int(next_disabled), username))
            db.execute('DELETE FROM sessions WHERE username=?', (username,))
            self._prune(db)
            self._audit(db, actor['username'], 'user-update', details={'target_username': username,
                        'changed_fields': [key for key, value in (('password', password), ('role', role), ('profiles', profiles), ('disabled', disabled)) if value is not None]})
            return _public(db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone())

    def delete_user(self, token, username):
        username = _username(username)
        with self._db(write=True) as db:
            actor = self._authorize(db, token, CAP_MANAGE_USERS)
            user = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
            if not user:
                raise IdentityError('unknown user')
            self._last_admin(db, user)
            db.execute('DELETE FROM users WHERE username=?', (username,))
            self._prune(db)
            self._audit(db, actor['username'], 'user-delete', details={'target_username': username})

    def record_audit(self, token, operation_id, action, *, profile=None, outcome='queued', details=None):
        """Record submission, without payload values; operation ID joins later results."""
        if (not isinstance(operation_id, str) or not re.fullmatch('[a-f0-9]{32}', operation_id)
                or not isinstance(action, str) or action not in _ACTIONS
                or not isinstance(outcome, str) or outcome not in _OUTCOMES):
            raise IdentityError('invalid audit identifiers or outcome')
        safe = {}
        if isinstance(details, dict):
            fields = details.get('changed_fields')
            if isinstance(fields, list):
                safe['changed_fields'] = sorted(set(value for value in fields[:128]
                    if isinstance(value, str) and re.fullmatch('[A-Za-z_][A-Za-z0-9_.-]{0,63}', value)))
        with self._db(write=True) as db:
            actor = self._authorize(db, token, CAP_OPERATE, profile)
            self._prune(db)
            self._audit(db, actor['username'], action, operation_id=operation_id, profile=profile,
                        outcome=outcome, details=safe)
            return db.execute('SELECT last_insert_rowid()').fetchone()[0]

    def list_audit(self, token, *, operation_id=None, limit=100, before_id=None):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise IdentityError('audit query limit must be between 1 and 1000')
        if operation_id is not None and (not isinstance(operation_id, str) or not re.fullmatch('[a-f0-9]{32}', operation_id)):
            raise IdentityError('invalid operation ID')
        if before_id is not None and (isinstance(before_id, bool) or not isinstance(before_id, int) or before_id < 1):
            raise IdentityError('invalid audit cursor')
        with self._db(write=True) as db:
            self._authorize(db, token, CAP_READ_AUDIT)
            self._prune(db)
            conditions, params = [], []
            if operation_id is not None:
                conditions.append('operation_id=?'); params.append(operation_id)
            if before_id is not None:
                conditions.append('id<?'); params.append(before_id)
            query = 'SELECT * FROM audit' + (' WHERE ' + ' AND '.join(conditions) if conditions else '')
            rows = db.execute(query+' ORDER BY id DESC LIMIT ?', (*params, limit))
            return [{**dict(row), 'details': json.loads(row['details'])} for row in rows]


def main():
    """Bootstrap/recovery reads its password from the local terminal only."""
    import argparse
    parser = argparse.ArgumentParser(description='Bootstrap or recover a local dnscomplex account')
    parser.add_argument('--db', required=True, type=Path)
    parser.add_argument('--username', default='admin')
    parser.add_argument('--reset-password', action='store_true',
                        help='reset an existing active account instead of bootstrapping')
    args = parser.parse_args()
    if not os.isatty(0) or not os.isatty(2):
        parser.error('bootstrap and password recovery require a local terminal')
    password = getpass.getpass('New account password: ')
    if not hmac.compare_digest(password.encode('utf-8'), getpass.getpass('Confirm password: ').encode('utf-8')):
        parser.error('passwords do not match')
    try:
        store = IdentityStore(args.db)
        if args.reset_password:
            store.reset_password_from_console(args.username, password, console=True)
        else:
            store.bootstrap_admin(args.username, password, console=True)
    except IdentityError as exc:
        parser.error(str(exc))
    print('Account password reset; all sessions revoked.' if args.reset_password else 'Initial administrator created.')


if __name__ == '__main__':
    main()
