#!/usr/bin/env python3
"""Private local gateway inventory and explicitly staged rollout queue.

This module has no network client or discovery path. Callers must configure
targets and inject any rollout adapter after checking their own authorization.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time


class RegistryError(Exception):
    pass


class ValidationError(RegistryError):
    pass


class Unauthorized(RegistryError):
    pass


class Forbidden(RegistryError):
    pass


class NotFound(RegistryError):
    pass


class Conflict(RegistryError):
    pass


NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
REFERENCE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
ROLES = {'primary', 'standby', 'edge', 'standalone', 'unknown'}
HEALTH = {'healthy', 'degraded', 'unhealthy', 'unknown'}
ROLLOUT_STATES = {'verified', 'rollback', 'blocked'}
SECRET_KEY = re.compile(r'(?:password|secret|token|credential|private.?key|authorization|api.?key|cookie)', re.I)
MAX_SNAPSHOT_BYTES = 128 * 1024
MAX_DIFF_DEPTH = 8
MAX_DIFF_ITEMS = 256


def _name(value, label):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValidationError(f'{label} 格式不正確。')
    return value


def _reference(value, label):
    if not isinstance(value, str) or not REFERENCE.fullmatch(value):
        raise ValidationError(f'{label} 格式不正確。')
    return value


def _timestamp(value, label, now):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValidationError(f'{label} 時間不正確。')
    if value < 0 or value > now + 300:
        raise ValidationError(f'{label} 時間不在允許範圍。')
    return float(value)


def _mask(value, depth=0):
    if depth > MAX_DIFF_DEPTH:
        raise ValidationError('差異內容巢狀過深。')
    if isinstance(value, dict):
        if len(value) > MAX_DIFF_ITEMS or any(not isinstance(key, str) for key in value):
            raise ValidationError('差異內容格式不正確。')
        return {key: ('[masked]' if SECRET_KEY.search(key) else _mask(item, depth + 1))
                for key, item in value.items()}
    if isinstance(value, list):
        if len(value) > MAX_DIFF_ITEMS:
            raise ValidationError('差異內容項目過多。')
        return [_mask(item, depth + 1) for item in value]
    if isinstance(value, str):
        return value[:4096]
    if isinstance(value, float) and not math.isfinite(value):
        raise ValidationError('差異內容含有非有限數值。')
    if value is None or isinstance(value, (bool, int, float)):
        return value
    raise ValidationError('差異內容含有不支援的資料。')


class GatewayRegistry:
    """Local store for preconfigured identities and staged, adapter-driven work.

    Admin-facing methods (configure/provision/revoke/inventory/enqueue) are
    privileged local APIs; the embedding HTTP service must authorize callers.
    An agent credential is accepted only by ``record_snapshot`` and is scoped
    to its one configured site/gateway pair.
    """

    def __init__(self, path, clock=None):
        self.path = Path(path)
        self.clock = clock or time.time
        self._prepare_database()
        with self._db(write=True) as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS gateways (
                    site TEXT NOT NULL,
                    gateway TEXT NOT NULL,
                    configured_role TEXT NOT NULL,
                    version TEXT,
                    role TEXT NOT NULL,
                    health TEXT NOT NULL,
                    sampled_at REAL,
                    evidence_at REAL,
                    diff_json TEXT NOT NULL DEFAULT '{}',
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (site, gateway)
                );
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    site TEXT NOT NULL,
                    gateway TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    active INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    revoked_at REAL,
                    FOREIGN KEY (site, gateway) REFERENCES gateways(site, gateway)
                );
                CREATE INDEX IF NOT EXISTS agents_scope ON agents(site, gateway, active);
                CREATE TABLE IF NOT EXISTS rollouts (
                    operation_id TEXT PRIMARY KEY,
                    candidate_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rollout_items (
                    operation_id TEXT NOT NULL REFERENCES rollouts(operation_id) ON DELETE CASCADE,
                    ordinal INTEGER NOT NULL,
                    site TEXT NOT NULL,
                    gateway TEXT NOT NULL,
                    expected_agent_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actual_operation_id TEXT,
                    result_json TEXT NOT NULL DEFAULT '{}',
                    message TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (operation_id, site, gateway),
                    UNIQUE (operation_id, ordinal)
                );
            ''')

    def _prepare_database(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError('Registry 資料庫必須是一般檔案。')
        os.chmod(self.path, 0o600)

    @contextmanager
    def _db(self, write=False):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA busy_timeout=10000')
        try:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _identity(row):
        return {'agent_id': row['agent_id'], 'site': row['site'], 'gateway': row['gateway']}

    def configure_gateway(self, site, gateway, role='unknown'):
        site, gateway = _name(site, 'site'), _name(gateway, 'gateway')
        if not isinstance(role, str) or role not in ROLES:
            raise ValidationError('role 不支援。')
        now = float(self.clock())
        with self._db(write=True) as db:
            db.execute('''INSERT INTO gateways(site,gateway,configured_role,role,health,updated_at)
                          VALUES(?,?,?,?,?,?) ON CONFLICT(site,gateway) DO UPDATE SET
                          configured_role=excluded.configured_role, role=excluded.configured_role,
                          health='unknown', sampled_at=NULL, evidence_at=NULL, diff_json='{}',
                          updated_at=excluded.updated_at''',
                       (site, gateway, role, role, 'unknown', now))
        return {'site': site, 'gateway': gateway, 'role': role}

    def provision_agent(self, site, gateway):
        site, gateway = _name(site, 'site'), _name(gateway, 'gateway')
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        agent_id, now = secrets.token_hex(16), float(self.clock())
        with self._db(write=True) as db:
            target = db.execute('SELECT 1 FROM gateways WHERE site=? AND gateway=?', (site, gateway)).fetchone()
            if not target:
                raise NotFound('閘道尚未預配置。')
            db.execute('UPDATE agents SET active=0, revoked_at=? WHERE site=? AND gateway=? AND active=1',
                       (now, site, gateway))
            db.execute('''INSERT INTO agents(agent_id,site,gateway,token_hash,active,created_at)
                          VALUES(?,?,?,?,1,?)''', (agent_id, site, gateway, token_hash, now))
        return {'agent_id': agent_id, 'site': site, 'gateway': gateway, 'token': token}

    def revoke_agent(self, agent_id):
        agent_id = _reference(agent_id, 'agent_id')
        now = float(self.clock())
        with self._db(write=True) as db:
            result = db.execute('UPDATE agents SET active=0,revoked_at=? WHERE agent_id=? AND active=1',
                                (now, agent_id))
            if not result.rowcount:
                raise NotFound('有效 agent 不存在。')
        return {'agent_id': agent_id, 'revoked': True}

    def authenticate(self, token):
        if not isinstance(token, str) or not 32 <= len(token) <= 256:
            raise Unauthorized('agent 憑證無效。')
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self._db() as db:
            row = db.execute('SELECT * FROM agents WHERE token_hash=? AND active=1', (digest,)).fetchone()
        if not row or not hmac.compare_digest(row['token_hash'], digest):
            raise Unauthorized('agent 憑證無效。')
        return self._identity(row)

    def record_snapshot(self, token, snapshot):
        identity = self.authenticate(token)
        if not isinstance(snapshot, dict):
            raise ValidationError('snapshot 格式不正確。')
        site, gateway = _name(snapshot.get('site'), 'site'), _name(snapshot.get('gateway'), 'gateway')
        if (site, gateway) != (identity['site'], identity['gateway']):
            raise Unauthorized('agent 不可更新其他閘道。')
        version = snapshot.get('version')
        if not isinstance(version, str) or not version or len(version) > 80 or not version.isprintable():
            raise ValidationError('version 格式不正確。')
        role, health = snapshot.get('role'), snapshot.get('health')
        if not isinstance(role, str) or not isinstance(health, str) or role not in ROLES or health not in HEALTH:
            raise ValidationError('role 或 health 不支援。')
        now = float(self.clock())
        sampled = _timestamp(snapshot.get('sampled_at'), 'sampled_at', now)
        evidence = snapshot.get('evidence_at')
        if evidence is not None:
            evidence = _timestamp(evidence, 'evidence_at', now)
        masked = _mask(snapshot.get('diff', {}))
        encoded = json.dumps(masked, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
        if len(encoded.encode()) > MAX_SNAPSHOT_BYTES:
            raise ValidationError('差異內容過大。')
        with self._db(write=True) as db:
            configured = db.execute('SELECT configured_role FROM gateways WHERE site=? AND gateway=?',
                                    (site, gateway)).fetchone()
            if not configured:
                raise NotFound('閘道尚未預配置。')
            if role != configured['configured_role']:
                raise Forbidden('agent 回報的 role 與預配置身份不符。')
            db.execute('''UPDATE gateways SET version=?,role=?,health=?,sampled_at=?,evidence_at=?,
                          diff_json=?,updated_at=? WHERE site=? AND gateway=?''',
                       (version, role, health, sampled, evidence, encoded, now, site, gateway))
        return self._gateway(site, gateway, now, 300)

    def _gateway(self, site, gateway, now, max_age):
        with self._db() as db:
            row = db.execute('SELECT * FROM gateways WHERE site=? AND gateway=?', (site, gateway)).fetchone()
            active = db.execute('SELECT agent_id FROM agents WHERE site=? AND gateway=? AND active=1',
                                (site, gateway)).fetchone()
        if not row:
            raise NotFound('閘道不存在。')
        sampled = row['sampled_at']
        evidence = row['evidence_at']
        return {'site': row['site'], 'gateway': row['gateway'], 'version': row['version'],
                'role': row['role'], 'health': row['health'], 'sampled_at': sampled,
                'evidence_at': evidence, 'diff': json.loads(row['diff_json']),
                'agent_id': active['agent_id'] if active else None,
                'fresh': sampled is not None and 0 <= now - sampled <= max_age,
                'evidence_fresh': evidence is not None and 0 <= now - evidence <= max_age}

    def inventory(self, site=None, gateway=None, max_age=300):
        if site is not None:
            site = _name(site, 'site')
        if gateway is not None:
            gateway = _name(gateway, 'gateway')
        if (isinstance(max_age, bool) or not isinstance(max_age, (int, float)) or
                not math.isfinite(max_age) or max_age <= 0):
            raise ValidationError('max_age 必須大於零。')
        now = float(self.clock())
        query = 'SELECT site,gateway FROM gateways'
        conditions, params = [], []
        if site:
            conditions.append('site=?'); params.append(site)
        if gateway:
            conditions.append('gateway=?'); params.append(gateway)
        if conditions:
            query += ' WHERE ' + ' AND '.join(conditions)
        query += ' ORDER BY site,gateway'
        with self._db() as db:
            targets = db.execute(query, params).fetchall()
        return [self._gateway(row['site'], row['gateway'], now, max_age) for row in targets]

    def enqueue_rollout(self, operation_id, candidate_id, targets, approved_agents):
        operation_id = _reference(operation_id, 'operation_id')
        candidate_id = _reference(candidate_id, 'candidate_id')
        if not isinstance(targets, list) or not 1 <= len(targets) <= 10:
            raise ValidationError('每批需包含 1 至 10 個預配置目標。')
        if not isinstance(approved_agents, dict):
            raise Forbidden('必須提供明確核准的 agent 身份。')
        normalized = []
        seen = set()
        for target in targets:
            if not isinstance(target, dict):
                raise ValidationError('rollout 目標格式不正確。')
            site, gateway = _name(target.get('site'), 'site'), _name(target.get('gateway'), 'gateway')
            if (site, gateway) in seen:
                raise ValidationError('rollout 目標不可重複。')
            seen.add((site, gateway))
            normalized.append((site, gateway))
        normalized.sort()
        now = float(self.clock())
        with self._db(write=True) as db:
            existing = db.execute('SELECT candidate_id FROM rollouts WHERE operation_id=?', (operation_id,)).fetchone()
            if existing:
                saved = db.execute('''SELECT site,gateway,expected_agent_id FROM rollout_items
                                      WHERE operation_id=? ORDER BY ordinal''', (operation_id,)).fetchall()
                requested = [(site, gateway, approved_agents.get(f'{site}/{gateway}')) for site, gateway in normalized]
                actual = [(row['site'], row['gateway'], row['expected_agent_id']) for row in saved]
                if existing['candidate_id'] != candidate_id or requested != actual:
                    raise Conflict('operation_id 已用於不同候選或核准範圍。')
            else:
                db.execute('INSERT INTO rollouts VALUES(?,?,?,?,?)', (operation_id, candidate_id, 'pending', now, now))
                for index, (site, gateway) in enumerate(normalized):
                    target = db.execute('SELECT 1 FROM gateways WHERE site=? AND gateway=?', (site, gateway)).fetchone()
                    if not target:
                        raise NotFound('rollout 只允許已預配置的閘道。')
                    key = f'{site}/{gateway}'
                    approved = approved_agents.get(key)
                    active = db.execute('''SELECT agent_id FROM agents WHERE site=? AND gateway=? AND active=1''',
                                        (site, gateway)).fetchone()
                    if not active or not isinstance(approved, str) or active['agent_id'] != approved:
                        raise Forbidden('核准身份不符合該站點閘道。')
                    db.execute('''INSERT INTO rollout_items(operation_id,ordinal,site,gateway,expected_agent_id,
                                  state,updated_at) VALUES(?,?,?,?,?,'pending',?)''',
                               (operation_id, index, site, gateway, approved, now))
        return self.get_rollout(operation_id)

    def get_rollout(self, operation_id):
        operation_id = _reference(operation_id, 'operation_id')
        with self._db() as db:
            rollout = db.execute('SELECT * FROM rollouts WHERE operation_id=?', (operation_id,)).fetchone()
            items = db.execute('SELECT * FROM rollout_items WHERE operation_id=? ORDER BY ordinal',
                               (operation_id,)).fetchall()
        if not rollout:
            raise NotFound('rollout 不存在。')
        return {'operation_id': rollout['operation_id'], 'candidate_id': rollout['candidate_id'],
                'state': rollout['state'], 'items': [self._item(row) for row in items]}

    @staticmethod
    def _item(row):
        return {'site': row['site'], 'gateway': row['gateway'], 'agent_id': row['expected_agent_id'],
                'state': row['state'], 'actual_operation_id': row['actual_operation_id'],
                'result': json.loads(row['result_json']), 'message': row['message']}

    @contextmanager
    def _rollout_execution(self, operation_id):
        digest = hashlib.sha256(operation_id.encode()).hexdigest()
        lock = self.path.with_name(f'.{self.path.name}.rollout-{digest}.lock')
        try:
            fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as error:
            raise RegistryError('無法安全開啟 rollout 執行鎖。') from error
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise RegistryError('rollout 執行鎖必須是所有者限定的一般檔案。')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield None
            else:
                yield fd
        finally:
            os.close(fd)

    def run_next(self, operation_id, adapter, max_evidence_age=300, *, reconcile=None):
        operation_id = _reference(operation_id, 'operation_id')
        if not callable(adapter) or (reconcile is not None and not callable(reconcile)):
            raise ValidationError('必須注入 rollout adapter；本模組不會連線至閘道。')
        if (isinstance(max_evidence_age, bool) or not isinstance(max_evidence_age, (int, float)) or
                not math.isfinite(max_evidence_age) or max_evidence_age <= 0):
            raise ValidationError('max_evidence_age 必須大於零。')
        with self._rollout_execution(operation_id) as fd:
            if fd is None:
                return self.get_rollout(operation_id)
            return self._run_next(operation_id, adapter, reconcile, max_evidence_age, fd)

    def _run_next(self, operation_id, adapter, reconcile, max_evidence_age, lock_fd):
        now = float(self.clock())
        with self._db(write=True) as db:
            rollout = db.execute('SELECT * FROM rollouts WHERE operation_id=?', (operation_id,)).fetchone()
            if not rollout:
                raise NotFound('rollout 不存在。')
            rows = db.execute('SELECT * FROM rollout_items WHERE operation_id=? ORDER BY ordinal',
                               (operation_id,)).fetchall()
            running = next((row for row in rows if row['state'] == 'running'), None)
            if running:
                item, execute, started_at = running, reconcile, running['updated_at']
            else:
                item = self._claim_next(db, rollout, rows, now, max_evidence_age)
                execute, started_at = adapter, now
            if item is None or execute is None:
                db.commit()
                return self.get_rollout(operation_id)
            request = {'operation_id': operation_id, 'candidate_id': rollout['candidate_id'],
                       'site': item['site'], 'gateway': item['gateway'],
                       'approved_agent_id': item['expected_agent_id'], 'started_at': started_at,
                       'execution_lock_fd': lock_fd}

        try:
            response = execute(request)
        except Exception:
            response = None
        if response is None:
            # An interrupted request may already have reached the gateway.
            # Keep its running claim until the trusted adapter reconciles its outcome.
            return self.get_rollout(operation_id)
        return self._finish_item(operation_id, item['ordinal'], request, response, max_evidence_age)

    def _claim_next(self, db, rollout, rows, now, max_evidence_age):
        pending = next((row for row in rows if row['state'] == 'pending'), None)
        if pending is None or rollout['state'] in ('complete', 'halted'):
            return None
        operation_id = rollout['operation_id']
        if any(row['state'] != 'verified' for row in rows[:pending['ordinal']]):
            self._halt_pending(db, operation_id, '前一目標未驗收通過，停止後續批次。', now)
            db.execute('UPDATE rollouts SET state=?,updated_at=? WHERE operation_id=?', ('halted', now, operation_id))
            return None
        target = (pending['site'], pending['gateway'])
        if db.execute("SELECT 1 FROM rollout_items WHERE site=? AND gateway=? AND state='running'", target).fetchone():
            return None
        gateway = db.execute('SELECT * FROM gateways WHERE site=? AND gateway=?', target).fetchone()
        active = db.execute('SELECT agent_id FROM agents WHERE site=? AND gateway=? AND active=1', target).fetchone()
        if (not gateway or gateway['health'] != 'healthy' or gateway['sampled_at'] is None or
                gateway['evidence_at'] is None or
                not 0 <= now - gateway['sampled_at'] <= max_evidence_age or
                not 0 <= now - gateway['evidence_at'] <= max_evidence_age or
                not active or active['agent_id'] != pending['expected_agent_id']):
            db.execute('UPDATE rollout_items SET state=?,message=?,updated_at=? WHERE operation_id=? AND ordinal=?',
                       ('blocked', '健康證據過期、閘道不健康或核准身份已撤銷。', now, operation_id, pending['ordinal']))
            self._halt_pending(db, operation_id, '先前目標因證據或身份未通過檢查。', now)
            db.execute('UPDATE rollouts SET state=?,updated_at=? WHERE operation_id=?', ('halted', now, operation_id))
            return None
        db.execute('UPDATE rollout_items SET state=?,updated_at=? WHERE operation_id=? AND ordinal=?',
                   ('running', now, operation_id, pending['ordinal']))
        return pending

    def _halt_pending(self, db, operation_id, message, now):
        db.execute("UPDATE rollout_items SET state='blocked',message=?,updated_at=? "
                   "WHERE operation_id=? AND state='pending'", (message, now, operation_id))

    def _finish_item(self, operation_id, ordinal, request, response, max_evidence_age):
        now = float(self.clock())
        actual_id = response.get('operation_id') if isinstance(response, dict) else None
        if not isinstance(actual_id, str) or not REFERENCE.fullmatch(actual_id):
            actual_id = None
        identity_ok = isinstance(response, dict) and all(response.get(key) == request[key]
                         for key in ('site', 'gateway')) and response.get('agent_id') == request['approved_agent_id']
        state = response.get('state') if isinstance(response, dict) else None
        evidence_at = response.get('evidence_at') if isinstance(response, dict) else None
        evidence_ok = (isinstance(evidence_at, (int, float)) and not isinstance(evidence_at, bool) and
                       math.isfinite(evidence_at) and 0 <= now - evidence_at <= max_evidence_age and
                       request['started_at'] <= evidence_at and
                       response.get('verified') is True)
        if state not in ROLLOUT_STATES or not identity_ok or not actual_id or (state == 'verified' and not evidence_ok):
            state = 'blocked'
            message = 'adapter 結果缺少核准身份、有效狀態、實際 operation ID 或新鮮驗收證據。'
        else:
            message = {'verified': '驗收證據已核對。', 'rollback': 'adapter 回報已回復。',
                       'blocked': 'adapter 回報此目標已阻擋。'}[state]
        try:
            result = _mask(response.get('result', {})) if isinstance(response, dict) else {}
            encoded = json.dumps(result, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
            if len(encoded.encode()) > MAX_SNAPSHOT_BYTES:
                raise ValidationError('adapter 結果過大。')
        except (TypeError, ValueError, ValidationError):
            state, message, encoded = 'blocked', 'adapter 結果無法安全保存。', '{}'
        with self._db(write=True) as db:
            if state == 'verified' and not db.execute('''SELECT 1 FROM agents WHERE agent_id=? AND site=?
                                                        AND gateway=? AND active=1''',
                                                      (request['approved_agent_id'], request['site'], request['gateway'])).fetchone():
                state, message = 'blocked', '核准身份已撤銷，停止後續批次。'
            updated = db.execute('''UPDATE rollout_items SET state=?,actual_operation_id=?,result_json=?,message=?,updated_at=?
                                    WHERE operation_id=? AND ordinal=? AND state='running' AND updated_at=?''',
                                 (state, actual_id, encoded, message, now, operation_id, ordinal, request['started_at']))
            if not updated.rowcount:
                db.commit()
                return self.get_rollout(operation_id)
            if state != 'verified':
                self._halt_pending(db, operation_id, '前一目標未驗收通過，停止後續批次。', now)
                rollout_state = 'halted'
            else:
                remaining = db.execute("SELECT 1 FROM rollout_items WHERE operation_id=? AND state IN ('pending','running') LIMIT 1",
                                       (operation_id,)).fetchone()
                rollout_state = 'pending' if remaining else 'complete'
            db.execute('UPDATE rollouts SET state=?,updated_at=? WHERE operation_id=?',
                       (rollout_state, now, operation_id))
        return self.get_rollout(operation_id)
