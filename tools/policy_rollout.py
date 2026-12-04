#!/usr/bin/env python3
"""Local evidence gate for a narrow policy rollout.

The gate never writes to routers or production hosts. It reads the real local
dnscomplex operation manifest and accepts LAN evidence only when produced by
``capture_lan_probe`` during the same approved rollout window.
"""
import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import sqlite3
import subprocess
import sys
import time


class GateError(Exception):
    pass


_SEAL = object()
HEX32 = re.compile(r'[a-f0-9]{32}\Z')
SHA256 = re.compile(r'[a-f0-9]{64}\Z')
IDENTITY = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
APPROVER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\Z')
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_PROBE_BYTES = 256 * 1024
MAX_TOTAL_BUDGET = 3600
DEFAULT_SAMPLE_MAX_AGE = 60
DEFAULT_RECEIPT_MAX_AGE = 120
OPERATION_ACTIONS = {'config', 'wizard-apply', 'egress-apply', 'domain-batch', 'set-xray-uri',
                     'set-xray-json', 'rules-domain', 'rules-geosite', 'fix', 'refresh-nftsets',
                     'refresh-cn-overrides', 'update-geosite', 'mss-calibrate', 'set-egress',
                     'set-socks', 'set-ipsec', 'set-web-password', 'set-local-host',
                     'set-update-time', 'add-domain', 'remove-domain', 'test-xray'}


def _load_probe_module():
    path = Path(__file__).resolve().with_name('lan_path_probe.py')
    spec = importlib.util.spec_from_file_location('policy_rollout_lan_probe', path)
    if spec is None or spec.loader is None:
        raise RuntimeError('LAN probe module is unavailable')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lan_probe = _load_probe_module()


def _scope(value):
    if not isinstance(value, (list, tuple)) or not value:
        raise GateError('核准範圍不可為空。')
    if any(not isinstance(item, str) or not IDENTITY.fullmatch(item) for item in value):
        raise GateError('核准範圍含有無效身份。')
    if len(set(value)) != len(value):
        raise GateError('核准範圍不可重複。')
    return tuple(sorted(value))


def _epoch(value, label):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise GateError(f'{label} 時間不正確。')
    return float(value)


def _canonical_hash(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _ca_digest(path):
    if not isinstance(path, str) or not path:
        raise GateError('核准 CA 路徑不正確。')
    ca_path = Path(path)
    try:
        info = ca_path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > 1024 * 1024:
            raise GateError('CA 必須是有界的一般檔案。')
        digest = hashlib.sha256(ca_path.read_bytes()).hexdigest()
    except GateError:
        raise
    except OSError:
        raise GateError('核准 CA 檔案無法讀取。') from None
    return str(ca_path), digest


@dataclass(frozen=True)
class RolloutWindow:
    approval_id: str
    approved_by: str
    operation_id: str
    candidate_sha256: str
    scope: tuple
    resolver: str
    domain: str
    https_url: str
    ipv6_policy: str
    egress_cidrs: tuple
    ca_file: str | None
    ca_sha256: str | None
    started_at: float
    deadline: float
    approval_expires_at: float
    _digest: str
    _seal: object


@dataclass(frozen=True)
class CompletedProbe:
    operation_id: str
    candidate_sha256: str
    identity: str
    sampled_at: float
    completed_at: float
    payload_json: str
    payload_sha256: str
    window_digest: str
    _seal: object


@dataclass(frozen=True)
class VerifiedBatch:
    operation_id: str
    candidate_sha256: str
    scope: tuple
    verified_at: float
    oldest_sample_at: float
    manifest_sha256: str
    evidence_sha256: tuple
    window_digest: str
    _seal: object


@dataclass(frozen=True)
class ExpansionGrant:
    operation_id: str
    candidate_sha256: str
    scope: tuple
    granted_at: float
    window_digest: str
    _seal: object


def prepare_rollout(approval, *, total_budget, now=None):
    """Freeze an already-authorized operation, candidate, scope and deadline."""
    now = time.time() if now is None else _epoch(now, 'now')
    if not isinstance(approval, dict):
        raise GateError('必須提供已核准的範圍。')
    approval_id = approval.get('approval_id')
    operation_id = approval.get('operation_id')
    candidate = approval.get('candidate_sha256')
    approver = approval.get('approved_by')
    if not isinstance(approval_id, str) or not HEX32.fullmatch(approval_id):
        raise GateError('核准 ID 格式不正確。')
    if not isinstance(operation_id, str) or not HEX32.fullmatch(operation_id):
        raise GateError('必須指定真實 operation ID。')
    if not isinstance(candidate, str) or not SHA256.fullmatch(candidate):
        raise GateError('candidate SHA-256 格式不正確。')
    if not isinstance(approver, str) or not APPROVER.fullmatch(approver):
        raise GateError('必須記錄核准者身份。')
    scope = _scope(approval.get('scope'))
    probe = approval.get('probe')
    if not isinstance(probe, dict):
        raise GateError('核准內容必須固定 LAN probe 目標。')
    if set(probe) - {'resolver', 'domain', 'https_url', 'ipv6_policy', 'egress_cidrs', 'ca_file', 'ca_sha256'}:
        raise GateError('核准 probe 含有未知欄位。')
    resolver, domain, https_url = (probe.get(key) for key in ('resolver', 'domain', 'https_url'))
    if not all(isinstance(value, str) and value for value in (resolver, domain, https_url)):
        raise GateError('核准 probe 缺少 resolver、domain 或 HTTPS URL。')
    try:
        lan_probe._resolver(resolver)
        domain = lan_probe._validate_domain(domain)
        lan_probe._https_target(https_url)
    except (ValueError, TypeError):
        raise GateError('核准 probe 目標格式不正確。') from None
    ipv6_policy, cidrs = probe.get('ipv6_policy'), probe.get('egress_cidrs')
    if ipv6_policy not in ('required', 'suppressed'):
        raise GateError('核准 probe 必須指定 AAAA 政策。')
    if not isinstance(cidrs, list) or not 1 <= len(cidrs) <= 16 or not all(isinstance(value, str) for value in cidrs):
        raise GateError('核准 probe 必須指定預期出口網段。')
    try:
        networks = [ipaddress.ip_network(value, strict=True) for value in cidrs]
        if any(network.prefixlen == 0 for network in networks):
            raise ValueError
        egress_cidrs = tuple(sorted({str(network) for network in networks}))
    except ValueError:
        raise GateError('核准出口網段格式不正確。') from None
    ca_file, ca_sha = probe.get('ca_file'), probe.get('ca_sha256')
    if ca_file is None and ca_sha is not None:
        raise GateError('CA 雜湊不可在沒有 CA 路徑時指定。')
    if ca_file is not None:
        ca_file, actual_ca_sha = _ca_digest(ca_file)
        if not isinstance(ca_sha, str) or not SHA256.fullmatch(ca_sha) or ca_sha != actual_ca_sha:
            raise GateError('核准 CA 雜湊不符。')
    approved_at = _epoch(approval.get('approved_at'), 'approved_at')
    expires_at = _epoch(approval.get('expires_at'), 'expires_at')
    if not approved_at <= now < expires_at:
        raise GateError('核准尚未生效或已過期。')
    if isinstance(total_budget, bool) or not isinstance(total_budget, (int, float)) or not math.isfinite(total_budget):
        raise GateError('total deadline 預算不正確。')
    if not 60 <= total_budget <= MAX_TOTAL_BUDGET:
        raise GateError('total deadline 預算須介乎 60 至 3600 秒。')
    deadline = now + float(total_budget)
    if expires_at < deadline:
        raise GateError('核准期限短於 rollout total deadline。')
    values = {'approval_id': approval_id, 'approved_by': approver, 'operation_id': operation_id,
              'candidate_sha256': candidate, 'scope': scope, 'resolver': resolver,
              'domain': domain, 'https_url': https_url, 'ipv6_policy': ipv6_policy,
              'egress_cidrs': egress_cidrs, 'ca_file': ca_file, 'ca_sha256': ca_sha,
              'started_at': now,
              'deadline': deadline, 'approval_expires_at': expires_at}
    digest = _canonical_hash(values)
    return RolloutWindow(**values, _digest=digest, _seal=_SEAL)


def _valid_window(window, now):
    if not isinstance(window, RolloutWindow) or window._seal is not _SEAL:
        raise GateError('rollout window 不是由本機核准流程建立。')
    values = {'approval_id': window.approval_id, 'approved_by': window.approved_by,
              'operation_id': window.operation_id, 'candidate_sha256': window.candidate_sha256,
              'scope': window.scope, 'resolver': window.resolver, 'domain': window.domain,
              'https_url': window.https_url, 'ipv6_policy': window.ipv6_policy,
              'egress_cidrs': window.egress_cidrs, 'ca_file': window.ca_file, 'ca_sha256': window.ca_sha256,
              'started_at': window.started_at,
              'deadline': window.deadline, 'approval_expires_at': window.approval_expires_at}
    if _canonical_hash(values) != window._digest:
        raise GateError('rollout window 核准資料已變更。')
    if not window.started_at <= now < window.deadline:
        raise GateError('rollout total deadline 已到期或時鐘倒退。')
    if now >= window.approval_expires_at:
        raise GateError('核准已過期。')


def _parse_sample_time(value):
    if not isinstance(value, str) or len(value) > 64:
        raise GateError('LAN probe sampled_at 格式不正確。')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise GateError('LAN probe sampled_at 格式不正確。') from None
    if parsed.tzinfo is None:
        raise GateError('LAN probe sampled_at 必須含時區。')
    return parsed.astimezone(timezone.utc).timestamp()


def capture_lan_probe(window, *, identity, resolver, domain, https_url, timeout=5.0, ca_file=None):
    """Run the repository LAN probe and seal its completed result in memory."""
    now = time.time()
    _valid_window(window, now)
    if not isinstance(identity, str) or identity not in window.scope:
        raise GateError('LAN probe 身份不在核准範圍。')
    if (resolver, domain, https_url) != (window.resolver, window.domain, window.https_url):
        raise GateError('LAN probe 目標與核准參數不符。')
    if window.ca_file is None:
        if ca_file is not None:
            raise GateError('本次核准未允許指定 CA 檔。')
    else:
        actual_path, actual_sha = _ca_digest(window.ca_file)
        if ca_file is None or str(Path(ca_file)) != actual_path or actual_sha != window.ca_sha256:
            raise GateError('LAN probe CA 與核准檔案或 SHA-256 不符。')
    remaining = window.deadline - now
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= min(5.0, remaining):
        raise GateError('LAN probe 時限超出剩餘 total deadline。')
    started = time.time()
    try:
        payload = lan_probe.sample(identity=identity, resolver=resolver, domain=domain,
                                   https_url=https_url, timeout=float(timeout), ca_file=ca_file)
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                  separators=(',', ':'), allow_nan=False)
    except Exception as error:
        raise GateError(f'LAN probe 未完成：{type(error).__name__}。') from None
    finished = time.time()
    if finished >= window.deadline:
        raise GateError('LAN probe 完成時已超出 total deadline。')
    if len(payload_json.encode()) > MAX_PROBE_BYTES:
        raise GateError('LAN probe 結果超過大小限制。')
    try:
        value = json.loads(payload_json)
        if not isinstance(value, dict):
            raise GateError('LAN probe JSON 必須是 object。')
        sampled = _parse_sample_time(value.get('sampled_at'))
    except (TypeError, json.JSONDecodeError):
        raise GateError('LAN probe 未回傳完整 JSON。') from None
    return CompletedProbe(window.operation_id, window.candidate_sha256, identity, sampled, finished,
                          payload_json, hashlib.sha256(payload_json.encode()).hexdigest(),
                          window._digest, _SEAL)


def _read_operation(operations_root, operation_id, *, terminal_state='committed'):
    root = Path(operations_root)
    directory = root / operation_id
    manifest = directory / 'manifest.json'
    try:
        for path in (root, directory):
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise GateError('operation 路徑必須是本機擁有的私有目錄。')
        fd = os.open(manifest, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or
                    info.st_size > MAX_MANIFEST_BYTES):
                raise GateError('operation manifest 必須是本機擁有的私有一般檔案。')
            raw = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            raise GateError('operation manifest 超過大小限制。')
        value = json.loads(raw)
    except GateError:
        raise
    except (OSError, ValueError, json.JSONDecodeError):
        raise GateError('真實 operation manifest 無法讀取。') from None
    if not isinstance(value, dict):
        raise GateError('operation manifest 格式不正確。')
    expected_terminal = {
        'committed': value.get('phase') == 'committed' and value.get('rollback_state') == 'not-needed' and
                     value.get('error_code', '') == '',
        'rollback': value.get('phase') == 'rolled-back' and value.get('rollback_state') == 'verified',
    }
    if (terminal_state not in expected_terminal or
            value.get('schema_version') != 1 or value.get('id') != operation_id or
            value.get('owner_unit') != f'dnscomplex-operation@{operation_id}.service' or
            not expected_terminal[terminal_state] or value.get('action') not in OPERATION_ACTIONS):
        raise GateError('operation 未以同一 owner、候選及成功終態完成。')
    candidate = value.get('candidate_sha256')
    if not isinstance(candidate, str) or not SHA256.fullmatch(candidate):
        raise GateError('operation manifest 沒有有效 candidate SHA-256。')
    if isinstance(value.get('deadline'), bool) or not isinstance(value.get('deadline'), int):
        raise GateError('operation manifest deadline 不正確。')
    return value, hashlib.sha256(raw).hexdigest(), info.st_mtime


def verify_operation_manifest(operations_root, operation_id, *, candidate_sha256,
                              terminal_state='committed', started_at, now=None):
    """Read a private operation manifest and verify its terminal state and candidate."""
    now = time.time() if now is None else _epoch(now, 'now')
    started_at = _epoch(started_at, 'started_at')
    if not isinstance(operation_id, str) or not HEX32.fullmatch(operation_id):
        raise GateError('必須指定真實 operation ID。')
    if not isinstance(candidate_sha256, str) or not SHA256.fullmatch(candidate_sha256):
        raise GateError('candidate SHA-256 格式不正確。')
    if terminal_state not in ('committed', 'rollback'):
        raise GateError('operation 終態不支援。')
    if started_at > now:
        raise GateError('operation 開始時間晚於目前時間。')
    manifest, digest, terminal_at = _read_operation(operations_root, operation_id,
                                                    terminal_state=terminal_state)
    if manifest.get('candidate_sha256') != candidate_sha256:
        raise GateError('operation manifest candidate SHA 不符。')
    if terminal_at < started_at or terminal_at > now or terminal_at >= manifest['deadline']:
        raise GateError('operation 終態時間不在有效窗口內。')
    return {'operation_id': operation_id, 'candidate_sha256': candidate_sha256,
            'phase': manifest['phase'], 'rollback_state': manifest['rollback_state'],
            'manifest_sha256': digest, 'terminal_at': terminal_at,
            'deadline': manifest['deadline'], 'action': manifest['action']}


def _validate_completed_probe(probe, window, expected_identity, *, terminal_at, now, max_sample_age):
    if not isinstance(probe, CompletedProbe) or probe._seal is not _SEAL:
        raise GateError('只接受本機 LAN probe 完成器產生的證據。')
    if (probe.operation_id != window.operation_id or probe.candidate_sha256 != window.candidate_sha256 or
            probe.window_digest != window._digest or probe.identity != expected_identity):
        raise GateError('LAN probe 與本次 operation、candidate 或核准身份不一致。')
    if hashlib.sha256(probe.payload_json.encode()).hexdigest() != probe.payload_sha256:
        raise GateError('LAN probe 證據內容已變更。')
    try:
        payload = json.loads(probe.payload_json)
    except (TypeError, json.JSONDecodeError):
        raise GateError('LAN probe JSON 無法解析。') from None
    if not isinstance(payload, dict) or payload.get('schema_version') != 1 or payload.get('source_identity') != expected_identity:
        raise GateError('LAN probe 來源身份不符。')
    sampled = _parse_sample_time(payload.get('sampled_at'))
    timeout = payload.get('timeout_seconds')
    elapsed = payload.get('elapsed_seconds')
    if (sampled != probe.sampled_at or sampled < window.started_at or sampled < terminal_at or
            sampled > probe.completed_at or probe.completed_at > now or
            now - sampled > max_sample_age or probe.completed_at >= window.deadline or
            not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or
            not math.isfinite(timeout) or not 0.1 <= timeout <= 5 or
            not isinstance(elapsed, (int, float)) or isinstance(elapsed, bool) or
            not math.isfinite(elapsed) or not 0 <= elapsed <= timeout or
            payload.get('deadline_exceeded') is not False):
        raise GateError('LAN probe 時間、期限或完成狀態不合格。')
    dns = payload.get('dns')
    if not isinstance(dns, dict):
        raise GateError('LAN probe 缺少 DNS 完成證據。')
    for family, version in (('A', 4), ('AAAA', 6)):
        answer = dns.get(family)
        if family == 'AAAA' and window.ipv6_policy == 'suppressed':
            if (not isinstance(answer, dict) or answer.get('status') != 'failure' or
                    answer.get('reason') != 'no_answer' or answer.get('addresses') != []):
                raise GateError('LAN probe AAAA 結果與只回 IPv4 的核准政策不符。')
            continue
        if not isinstance(answer, dict) or answer.get('status') != 'success' or not isinstance(answer.get('addresses'), list) or not answer['addresses']:
            raise GateError(f'LAN probe {family} 查詢未成功。')
        try:
            if any(ipaddress.ip_address(address).version != version for address in answer['addresses']):
                raise ValueError
        except ValueError:
            raise GateError(f'LAN probe {family} 回答地址格式錯誤。') from None
    https, egress = payload.get('https'), payload.get('egress')
    if (not isinstance(https, dict) or https.get('status') != 'success' or
            isinstance(https.get('http_status'), bool) or not isinstance(https.get('http_status'), int) or
            not 200 <= https['http_status'] < 300):
        raise GateError('LAN probe HTTPS 未成功。')
    if not isinstance(egress, dict) or egress.get('status') != 'verified' or egress.get('evidence') != 'https_response':
        raise GateError('LAN probe 缺少 HTTPS 實測出口證據。')
    try:
        actual_egress = ipaddress.ip_address(egress.get('ip'))
    except ValueError:
        raise GateError('LAN probe 出口 IP 不正確。') from None
    if not any(actual_egress in ipaddress.ip_network(cidr) for cidr in window.egress_cidrs):
        raise GateError('LAN probe 出口 IP 超出核准範圍。')
    return payload, sampled


def verify_batch(window, operations_root, probes, *, batch_scope, now=None,
                 max_sample_age=DEFAULT_SAMPLE_MAX_AGE):
    """Verify one completed pilot batch; this returns a sealed receipt, not a boolean."""
    now = time.time() if now is None else _epoch(now, 'now')
    _valid_window(window, now)
    scope = _scope(batch_scope)
    if not set(scope).issubset(window.scope):
        raise GateError('批次超出已核准 scope。')
    if (not isinstance(max_sample_age, (int, float)) or isinstance(max_sample_age, bool) or
            not math.isfinite(max_sample_age) or max_sample_age <= 0):
        raise GateError('LAN probe 新鮮期限不正確。')
    if not isinstance(probes, (list, tuple)) or len(probes) != len(scope):
        raise GateError('每個批次身份都需要獨立完成的 LAN probe。')
    manifest, manifest_sha, terminal_at = _read_operation(operations_root, window.operation_id)
    if manifest['candidate_sha256'] != window.candidate_sha256:
        raise GateError('operation candidate SHA 與核准候選不同。')
    by_identity = {}
    sampled_times, evidence_hashes = [], []
    for probe in probes:
        if not isinstance(probe, CompletedProbe):
            raise GateError('手填 pass 欄位或 JSON 不構成 LAN probe 證據。')
        identity = probe.identity
        if identity in by_identity or identity not in scope:
            raise GateError('LAN probe 身份重複或不在本批範圍。')
        _payload, sampled = _validate_completed_probe(probe, window, identity,
                                                       terminal_at=terminal_at, now=now,
                                                       max_sample_age=max_sample_age)
        by_identity[identity] = probe
        sampled_times.append(sampled)
        evidence_hashes.append(probe.payload_sha256)
    if set(by_identity) != set(scope):
        raise GateError('LAN probe 證據未涵蓋本批所有核准身份。')
    return VerifiedBatch(window.operation_id, window.candidate_sha256, scope, now,
                         min(sampled_times), manifest_sha, tuple(sorted(evidence_hashes)),
                         window._digest, _SEAL)


def authorize_next_batch(window, receipt, next_scope, operations_root, *, now=None,
                         max_receipt_age=DEFAULT_RECEIPT_MAX_AGE):
    """Permit one later batch only when the first batch receipt remains current."""
    now = time.time() if now is None else _epoch(now, 'now')
    _valid_window(window, now)
    if not isinstance(receipt, VerifiedBatch) or receipt._seal is not _SEAL:
        raise GateError('升批必須使用本機驗證產生的 receipt。')
    if (receipt.window_digest != window._digest or receipt.operation_id != window.operation_id or
            receipt.candidate_sha256 != window.candidate_sha256):
        raise GateError('receipt 不屬於目前 rollout。')
    if (isinstance(max_receipt_age, bool) or not isinstance(max_receipt_age, (int, float)) or
            not math.isfinite(max_receipt_age) or max_receipt_age <= 0 or
            now - receipt.verified_at > max_receipt_age or receipt.verified_at > now or
            now - receipt.oldest_sample_at > max_receipt_age):
        raise GateError('首批驗收證據已過期。')
    scope = _scope(next_scope)
    if (not set(scope).issubset(window.scope) or set(scope).intersection(receipt.scope)):
        raise GateError('下一批超出核准範圍或與已驗收批次重疊。')
    manifest, manifest_sha, _terminal_at = _read_operation(operations_root, window.operation_id)
    if manifest['candidate_sha256'] != window.candidate_sha256 or manifest_sha != receipt.manifest_sha256:
        raise GateError('operation manifest 或 candidate 已變更，核准失效。')
    return ExpansionGrant(window.operation_id, window.candidate_sha256, scope, now,
                          window._digest, _SEAL)



class RolloutStateStore:
    """Persist signed rollout windows and verified batch receipts for local peers.

    Create one private directory per rollout operation. The store contains no LAN
    probe payloads or run credentials; only signed window metadata and receipt hashes.
    """
    def __init__(self, directory):
        self.directory = Path(directory)
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = self.directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_mode & 0o077):
                raise GateError('rollout state 必須位於本機擁有的私有目錄。')
            self.key_path = self.directory / 'rollout.key'
            self.database_path = self.directory / 'state.sqlite3'
            self._ensure_key()
            self._ensure_database()
        except GateError:
            raise
        except OSError:
            raise GateError('rollout state 目錄無法安全建立或讀取。') from None

    def _private_file(self, path, *, maximum_size):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_mode & 0o077 or info.st_size > maximum_size):
                os.close(fd)
                raise GateError('rollout state 檔案必須是本機擁有的私有一般檔案。')
            return fd
        except GateError:
            raise
        except OSError:
            raise GateError('rollout state 檔案無法安全開啟。') from None

    def _ensure_key(self):
        try:
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            fd = self._private_file(self.key_path, maximum_size=64)
            try:
                key = os.read(fd, 65)
            finally:
                os.close(fd)
            if len(key) != 32:
                raise GateError('rollout state 簽章 key 格式不正確。')
            self._key = key
            return
        except OSError:
            raise GateError('rollout state 簽章 key 無法安全建立。') from None
        try:
            key = os.urandom(32)
            os.write(fd, key)
            os.fsync(fd)
        finally:
            os.close(fd)
        self._key = key

    def _ensure_database(self):
        try:
            fd = os.open(self.database_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        except FileExistsError:
            fd = self._private_file(self.database_path, maximum_size=16 * 1024 * 1024)
            os.close(fd)
        except OSError:
            raise GateError('rollout state 資料庫無法安全建立。') from None
        try:
            with self._connection() as db:
                db.execute('CREATE TABLE IF NOT EXISTS records (kind TEXT PRIMARY KEY, body TEXT NOT NULL, mac TEXT NOT NULL)')
                db.execute('CREATE TABLE IF NOT EXISTS consumed (receipt_id TEXT PRIMARY KEY)')
            os.chmod(self.database_path, 0o600)
        except (OSError, sqlite3.Error):
            raise GateError('rollout state 資料庫無法初始化。') from None

    def _connect(self):
        fd = self._private_file(self.database_path, maximum_size=16 * 1024 * 1024)
        os.close(fd)
        try:
            return sqlite3.connect(self.database_path, timeout=5.0)
        except sqlite3.Error:
            raise GateError('rollout state 資料庫無法開啟。') from None

    @contextmanager
    def _connection(self):
        db = self._connect()
        try:
            with db:
                yield db
        finally:
            db.close()

    def _mac(self, kind, body):
        encoded = _canonical_hash(body)
        return hmac.new(self._key, (kind + ':' + encoded).encode(), hashlib.sha256).hexdigest()

    def _put(self, db, kind, body):
        text = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
        mac = self._mac(kind, body)
        db.execute('INSERT INTO records(kind, body, mac) VALUES(?, ?, ?) '
                   'ON CONFLICT(kind) DO UPDATE SET body=excluded.body, mac=excluded.mac',
                   (kind, text, mac))

    def _get(self, db, kind):
        try:
            row = db.execute('SELECT body, mac FROM records WHERE kind=?', (kind,)).fetchone()
            if row is None:
                raise GateError(f'rollout state 缺少 {kind} 記錄。')
            body = json.loads(row[0])
            if (not isinstance(body, dict) or not isinstance(row[1], str) or
                    not hmac.compare_digest(row[1], self._mac(kind, body))):
                raise GateError('rollout state 記錄簽章不符或內容已變更。')
            return body
        except GateError:
            raise
        except (TypeError, ValueError, json.JSONDecodeError, sqlite3.Error):
            raise GateError('rollout state 記錄格式不正確或資料庫損毀。') from None

    @staticmethod
    def _window_values(window):
        return {'approval_id': window.approval_id, 'approved_by': window.approved_by,
                'operation_id': window.operation_id, 'candidate_sha256': window.candidate_sha256,
                'scope': list(window.scope), 'resolver': window.resolver, 'domain': window.domain,
                'https_url': window.https_url, 'ipv6_policy': window.ipv6_policy,
                'egress_cidrs': list(window.egress_cidrs), 'ca_file': window.ca_file,
                'ca_sha256': window.ca_sha256, 'started_at': window.started_at,
                'deadline': window.deadline, 'approval_expires_at': window.approval_expires_at,
                'digest': window._digest}

    def _put_immutable(self, db, kind, body):
        row = db.execute('SELECT body, mac FROM records WHERE kind=?', (kind,)).fetchone()
        if row is not None:
            existing = self._get(db, kind)
            if _canonical_hash(existing) != _canonical_hash(body):
                raise GateError(f'{kind} 已存在，不可更換核准或驗收內容。')
            return
        self._put(db, kind, body)

    def _assert_saved_window(self, db, window):
        saved = self._get(db, 'window')
        if _canonical_hash(saved) != _canonical_hash(self._window_values(window)):
            raise GateError('rollout window 與此私有狀態庫不一致。')

    def save_window(self, window):
        now = time.time()
        _valid_window(window, now)
        body = self._window_values(window)
        with self._connection() as db:
            self._put_immutable(db, 'window', body)

    def load_window(self, *, now=None):
        now = time.time() if now is None else _epoch(now, 'now')
        with self._connection() as db:
            body = self._get(db, 'window')
        expected = {'approval_id', 'approved_by', 'operation_id', 'candidate_sha256', 'scope',
                    'resolver', 'domain', 'https_url', 'ipv6_policy', 'egress_cidrs', 'ca_file',
                    'ca_sha256', 'started_at', 'deadline', 'approval_expires_at', 'digest'}
        if set(body) != expected or not isinstance(body['scope'], list) or not isinstance(body['egress_cidrs'], list):
            raise GateError('rollout window state 欄位不正確。')
        values = {key: value for key, value in body.items() if key != 'digest'}
        values['scope'] = tuple(values['scope'])
        values['egress_cidrs'] = tuple(values['egress_cidrs'])
        window = RolloutWindow(**values, _digest=body['digest'], _seal=_SEAL)
        _valid_window(window, now)
        return window

    @staticmethod
    def _receipt_values(receipt):
        return {'operation_id': receipt.operation_id, 'candidate_sha256': receipt.candidate_sha256,
                'scope': list(receipt.scope), 'verified_at': receipt.verified_at,
                'oldest_sample_at': receipt.oldest_sample_at, 'manifest_sha256': receipt.manifest_sha256,
                'evidence_sha256': list(receipt.evidence_sha256), 'window_digest': receipt.window_digest}

    def _validate_receipt(self, window, receipt, operations_root, now, max_receipt_age):
        _valid_window(window, now)
        if not isinstance(receipt, VerifiedBatch) or receipt._seal is not _SEAL:
            raise GateError('只接受本機 verify_batch 產生的 receipt。')
        if (receipt.window_digest != window._digest or receipt.operation_id != window.operation_id or
                receipt.candidate_sha256 != window.candidate_sha256):
            raise GateError('receipt 不屬於目前 rollout。')
        scope = _scope(receipt.scope)
        if tuple(scope) != tuple(receipt.scope) or not set(scope).issubset(window.scope):
            raise GateError('receipt scope 不在原核准範圍。')
        if (not isinstance(receipt.manifest_sha256, str) or not SHA256.fullmatch(receipt.manifest_sha256) or
                not isinstance(receipt.evidence_sha256, tuple) or len(receipt.evidence_sha256) != len(scope) or
                any(not isinstance(item, str) or not SHA256.fullmatch(item) for item in receipt.evidence_sha256)):
            raise GateError('receipt 缺少有效 manifest 或獨立證據雜湊。')
        if (receipt.verified_at < window.started_at or receipt.verified_at >= window.deadline or
                receipt.verified_at > now or receipt.oldest_sample_at < window.started_at or
                receipt.oldest_sample_at > receipt.verified_at or now - receipt.verified_at > max_receipt_age or
                now - receipt.oldest_sample_at > max_receipt_age):
            raise GateError('receipt 超出核准期限或證據已過期。')
        manifest, manifest_sha, _terminal_at = _read_operation(operations_root, window.operation_id)
        if manifest.get('candidate_sha256') != window.candidate_sha256 or manifest_sha != receipt.manifest_sha256:
            raise GateError('operation manifest 或 candidate 已變更，核准失效。')
        return receipt

    def save_receipt(self, window, receipt, operations_root, *, now=None):
        now = time.time() if now is None else _epoch(now, 'now')
        self._validate_receipt(window, receipt, operations_root, now, DEFAULT_RECEIPT_MAX_AGE)
        body = self._receipt_values(receipt)
        with self._connection() as db:
            self._assert_saved_window(db, window)
            self._put_immutable(db, 'receipt', body)

    def load_receipt(self, window, operations_root, *, now=None,
                     max_receipt_age=DEFAULT_RECEIPT_MAX_AGE):
        now = time.time() if now is None else _epoch(now, 'now')
        if (isinstance(max_receipt_age, bool) or not isinstance(max_receipt_age, (int, float)) or
                not math.isfinite(max_receipt_age) or max_receipt_age <= 0):
            raise GateError('receipt 新鮮期限不正確。')
        with self._connection() as db:
            self._assert_saved_window(db, window)
            body = self._get(db, 'receipt')
            receipt_id = _canonical_hash(body)
            if db.execute('SELECT 1 FROM consumed WHERE receipt_id=?', (receipt_id,)).fetchone():
                raise GateError('receipt 已使用，不可重播。')
        expected = {'operation_id', 'candidate_sha256', 'scope', 'verified_at', 'oldest_sample_at',
                    'manifest_sha256', 'evidence_sha256', 'window_digest'}
        if (set(body) != expected or not isinstance(body['scope'], list) or
                not isinstance(body['evidence_sha256'], list)):
            raise GateError('receipt state 欄位不正確。')
        receipt = VerifiedBatch(body['operation_id'], body['candidate_sha256'], tuple(body['scope']),
                                body['verified_at'], body['oldest_sample_at'], body['manifest_sha256'],
                                tuple(body['evidence_sha256']), body['window_digest'], _SEAL)
        return self._validate_receipt(window, receipt, operations_root, now, max_receipt_age)

    def authorize_next_batch(self, window, next_scope, operations_root, *, now=None,
                             max_receipt_age=DEFAULT_RECEIPT_MAX_AGE):
        now = time.time() if now is None else _epoch(now, 'now')
        with self._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                self._assert_saved_window(db, window)
                body = self._get(db, 'receipt')
                receipt_id = _canonical_hash(body)
                if db.execute('SELECT 1 FROM consumed WHERE receipt_id=?', (receipt_id,)).fetchone():
                    raise GateError('receipt 已使用，不可重播。')
                expected = {'operation_id', 'candidate_sha256', 'scope', 'verified_at', 'oldest_sample_at',
                            'manifest_sha256', 'evidence_sha256', 'window_digest'}
                if (set(body) != expected or not isinstance(body['scope'], list) or
                        not isinstance(body['evidence_sha256'], list)):
                    raise GateError('receipt state 欄位不正確。')
                receipt = VerifiedBatch(body['operation_id'], body['candidate_sha256'], tuple(body['scope']),
                                        body['verified_at'], body['oldest_sample_at'], body['manifest_sha256'],
                                        tuple(body['evidence_sha256']), body['window_digest'], _SEAL)
                self._validate_receipt(window, receipt, operations_root, now, max_receipt_age)
                grant = authorize_next_batch(window, receipt, next_scope, operations_root,
                                             now=now, max_receipt_age=max_receipt_age)
                db.execute('INSERT INTO consumed(receipt_id) VALUES(?)', (receipt_id,))
                db.commit()
                return grant
            except Exception:
                db.rollback()
                raise

    @staticmethod
    def _queue_binding_request(window, *, rollout_operation_id, candidate_sha256,
                               pilot_scope, rollout_scope, target_bindings=None):
        if not isinstance(rollout_operation_id, str) or not IDENTITY.fullmatch(rollout_operation_id):
            raise GateError('registry rollout operation ID 格式不正確。')
        if not isinstance(candidate_sha256, str) or not SHA256.fullmatch(candidate_sha256):
            raise GateError('queue candidate SHA-256 格式不正確。')
        pilot_scope = _scope(pilot_scope)
        rollout_scope = _scope(rollout_scope)
        if candidate_sha256 != window.candidate_sha256:
            raise GateError('queue candidate 與 pilot window 不同。')
        if not set(rollout_scope).issubset(window.scope) or set(pilot_scope).intersection(rollout_scope):
            raise GateError('rollout queue scope 超出 window 或與 pilot scope 重疊。')
        request = {'rollout_operation_id': rollout_operation_id,
                'candidate_sha256': candidate_sha256,
                'pilot_scope': list(pilot_scope), 'rollout_scope': list(rollout_scope),
                'window_digest': window._digest}
        if target_bindings is not None:
            if not isinstance(target_bindings, dict) or not target_bindings:
                raise GateError('queue target bindings 不可為空。')
            normalized = {}
            bound_scope = []
            for target, binding in target_bindings.items():
                if (not isinstance(target, str) or target.count('/') != 1 or
                        not all(IDENTITY.fullmatch(part) for part in target.split('/')) or
                        not isinstance(binding, dict) or set(binding) != {'scope', 'adapter_sha256', 'agent_id'}):
                    raise GateError('queue target binding 欄位不正確。')
                scope = _scope(binding['scope'])
                adapter_sha = binding['adapter_sha256']
                agent_id = binding['agent_id']
                if not isinstance(adapter_sha, str) or not SHA256.fullmatch(adapter_sha) or not isinstance(agent_id, str) or not IDENTITY.fullmatch(agent_id):
                    raise GateError('queue target adapter 或 agent pin 格式不正確。')
                if set(bound_scope).intersection(scope):
                    raise GateError('queue target binding scope 不可重疊。')
                bound_scope.extend(scope)
                normalized[target] = {'scope': list(scope), 'adapter_sha256': adapter_sha,
                                      'agent_id': agent_id}
            if set(bound_scope) != set(rollout_scope):
                raise GateError('queue target bindings scope 與 rollout scope 不同。')
            request['target_bindings'] = normalized
        return request

    @staticmethod
    def _receipt_from_body(body):
        expected = {'operation_id', 'candidate_sha256', 'scope', 'verified_at', 'oldest_sample_at',
                    'manifest_sha256', 'evidence_sha256', 'window_digest'}
        if (set(body) != expected or not isinstance(body.get('scope'), list) or
                not isinstance(body.get('evidence_sha256'), list)):
            raise GateError('pilot receipt state 欄位不正確。')
        return VerifiedBatch(body['operation_id'], body['candidate_sha256'], tuple(body['scope']),
                             body['verified_at'], body['oldest_sample_at'], body['manifest_sha256'],
                             tuple(body['evidence_sha256']), body['window_digest'], _SEAL)

    def _get_rollout_binding(self, db, request):
        body = self._get(db, 'rollout_binding')
        expected = set(request) | {'receipt_id', 'bound_at'}
        if set(body) != expected or any(body.get(key) != value for key, value in request.items()):
            raise GateError('pilot receipt 已綁定到其他 rollout queue 或 scope。')
        return body

    def _validate_bound_pilot_receipt(self, db, window, request, binding,
                                     operations_root, now):
        receipt_body = self._get(db, 'receipt')
        if _canonical_hash(receipt_body) != binding.get('receipt_id'):
            raise GateError('rollout binding 指向其他 pilot receipt。')
        receipt = self._receipt_from_body(receipt_body)
        self._validate_receipt(window, receipt, operations_root, now, DEFAULT_RECEIPT_MAX_AGE)
        if tuple(request['pilot_scope']) != receipt.scope:
            raise GateError('pilot receipt scope 與 queue binding 不同。')
        return receipt

    def preflight_rollout(self, window, operations_root, *, rollout_operation_id,
                          candidate_sha256, pilot_scope, rollout_scope, target_bindings=None, now=None,
                          allow_expired=False, started_at=None):
        """Check a pilot receipt and queue binding without consuming the receipt."""
        now = time.time() if now is None else _epoch(now, 'now')
        request = self._queue_binding_request(window, rollout_operation_id=rollout_operation_id,
                                              candidate_sha256=candidate_sha256,
                                              pilot_scope=pilot_scope, rollout_scope=rollout_scope,
                                              target_bindings=target_bindings)
        if allow_expired:
            started_at = _epoch(started_at, 'started_at')
            if not window.started_at <= started_at < window.deadline or started_at > now:
                raise GateError('running rollout 不在 pilot window 內開始。')
            _valid_window(window, started_at)
        else:
            _valid_window(window, now)
        with self._connection() as db:
            self._assert_saved_window(db, window)
            row = db.execute("SELECT 1 FROM records WHERE kind='rollout_binding'").fetchone()
            if row:
                binding = self._get_rollout_binding(db, request)
                if (isinstance(binding.get('bound_at'), bool) or
                        not isinstance(binding.get('bound_at'), (int, float)) or
                        not window.started_at <= binding['bound_at'] < window.deadline or
                        binding['bound_at'] > now):
                    raise GateError('rollout binding 時間不在核准 window 內。')
                if not allow_expired:
                    self._validate_bound_pilot_receipt(db, window, request, binding,
                                                       operations_root, now)
                return binding
        receipt_time = started_at if allow_expired else now
        receipt = self.load_receipt(window, operations_root, now=receipt_time)
        if tuple(request['pilot_scope']) != receipt.scope:
            raise GateError('pilot receipt scope 與 allowlist pilot_scope 不同。')
        authorize_next_batch(window, receipt, request['rollout_scope'], operations_root, now=receipt_time)
        return request

    def bind_rollout(self, window, operations_root, *, rollout_operation_id,
                     candidate_sha256, pilot_scope, rollout_scope, target_bindings=None, now=None):
        """Consume the pilot receipt once and bind its grant to one exact queue."""
        now = time.time() if now is None else _epoch(now, 'now')
        _valid_window(window, now)
        request = self._queue_binding_request(window, rollout_operation_id=rollout_operation_id,
                                              candidate_sha256=candidate_sha256,
                                              pilot_scope=pilot_scope, rollout_scope=rollout_scope,
                                              target_bindings=target_bindings)
        with self._connection() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                self._assert_saved_window(db, window)
                row = db.execute("SELECT 1 FROM records WHERE kind='rollout_binding'").fetchone()
                if row:
                    binding = self._get_rollout_binding(db, request)
                    if (isinstance(binding.get('bound_at'), bool) or
                            not isinstance(binding.get('bound_at'), (int, float)) or
                            not window.started_at <= binding['bound_at'] < window.deadline):
                        raise GateError('rollout binding 時間不在核准 window 內。')
                    self._validate_bound_pilot_receipt(db, window, request, binding,
                                                       operations_root, now)
                    db.commit()
                    return binding
                body = self._get(db, 'receipt')
                receipt_id = _canonical_hash(body)
                if db.execute('SELECT 1 FROM consumed WHERE receipt_id=?', (receipt_id,)).fetchone():
                    raise GateError('pilot receipt 已使用且沒有相符的 queue binding。')
                receipt = self._receipt_from_body(body)
                self._validate_receipt(window, receipt, operations_root, now, DEFAULT_RECEIPT_MAX_AGE)
                if tuple(request['pilot_scope']) != receipt.scope:
                    raise GateError('pilot receipt scope 與 allowlist pilot_scope 不同。')
                authorize_next_batch(window, receipt, request['rollout_scope'], operations_root, now=now)
                binding = {**request, 'receipt_id': receipt_id, 'bound_at': now}
                self._put_immutable(db, 'rollout_binding', binding)
                db.execute('INSERT INTO consumed(receipt_id) VALUES(?)', (receipt_id,))
                db.commit()
                return binding
            except Exception:
                db.rollback()
                raise

def compare_rendered(baseline_root, candidate_root, domains):
    """Compare offline routing decisions from two locally rendered roots."""
    if not 1 <= len(domains) <= 8:
        raise GateError('請指定一至八個待比較的域名。')
    baseline, candidate = Path(baseline_root).resolve(), Path(candidate_root).resolve()
    manager = candidate/'usr/local/sbin/dnscomplex'
    if any(not (root/'etc/sing-box/config.json').is_file() for root in (baseline, candidate)) or not manager.is_file():
        raise GateError('請指定含有 sing-box 設定及工具的本機 renderer 產物。')
    deadline = time.monotonic() + 60
    rows = []
    for domain in domains:
        results = []
        for root in (baseline, candidate):
            try:
                proc = subprocess.run(['bash', str(manager), 'trace-domain', '--policy-only', domain],
                                      env={**os.environ, 'DNSCOMPLEX_FS_ROOT': str(root)}, capture_output=True,
                                      text=True, timeout=max(0.01, min(15.0, deadline - time.monotonic())))
                record = json.loads(proc.stdout)
                if proc.returncode not in (0, 2) or record.get('scope') != 'offline-rule-policy':
                    raise ValueError
            except (ValueError, OSError, subprocess.SubprocessError):
                raise GateError('無法在時限內從本機 renderer 產物判定規則。') from None
            results.append(record)
        before, after = results
        known = 'unknown' not in (before['profile'], after['profile'])
        rows.append({'domain': after['domain'], 'before': before, 'after': after,
                     'changed': before != after if known else None})
    return {'status': 'complete' if all(row['changed'] is not None for row in rows) else 'unknown', 'domains': rows}


def main():
    parser = argparse.ArgumentParser(description='Compare policy from two trusted, local dry-run render trees.')
    parser.add_argument('--baseline-root', required=True)
    parser.add_argument('--candidate-root', required=True)
    parser.add_argument('domains', nargs='+')
    args = parser.parse_args()
    try:
        result = compare_rendered(args.baseline_root, args.candidate_root, args.domains)
    except GateError as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['status'] == 'complete' else 2


if __name__ == '__main__':
    raise SystemExit(main())
