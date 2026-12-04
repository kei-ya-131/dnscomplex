#!/usr/bin/env python3
"""Run one locally approved gateway rollout adapter step.

This CLI never parses shell commands or connects to a gateway itself. It invokes
one pinned local executable with ``apply`` or ``reconcile`` and a fixed JSON
worker protocol on stdin. An ambiguous result leaves the registry item running.
"""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time


class RolloutCliError(Exception):
    pass


ROOT = Path(__file__).resolve().parent
REGISTRY_PATH = ROOT / 'gateway_registry.py'
REGISTRY_SPEC = importlib.util.spec_from_file_location('gateway_registry_for_rollout', REGISTRY_PATH)
if REGISTRY_SPEC is None or REGISTRY_SPEC.loader is None:
    raise RuntimeError('gateway_registry.py is unavailable')
registry_module = importlib.util.module_from_spec(REGISTRY_SPEC)
REGISTRY_SPEC.loader.exec_module(registry_module)
POLICY_SPEC = importlib.util.spec_from_file_location('policy_rollout_for_gateway', ROOT / 'policy_rollout.py')
if POLICY_SPEC is None or POLICY_SPEC.loader is None:
    raise RuntimeError('policy_rollout.py is unavailable')
policy_module = importlib.util.module_from_spec(POLICY_SPEC)
POLICY_SPEC.loader.exec_module(policy_module)

SHA256 = re.compile(r'[a-f0-9]{64}\Z')
OPERATION_HEX32 = re.compile(r'[a-f0-9]{32}\Z')
OPERATION_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
MAX_ALLOWLIST_BYTES = 64 * 1024
MAX_EXECUTABLE_BYTES = 16 * 1024 * 1024
MAX_STREAM_BYTES = 64 * 1024
MAX_TIMEOUT = 30.0
PROTOCOL = 'dnscomplex.gateway-rollout.v1'
WORKER_RESULT_KEYS = {
    'schema_version', 'candidate_sha256', 'scope', 'actual_operation_id',
    'terminal_state', 'evidence_at', 'verified', 'readiness', 'rollback', 'result',
}
WORKER_STATES = {'verified', 'rollback', 'blocked'}
READINESS = {'ready', 'not_ready', 'unknown'}
ROLLBACK = {'not_needed', 'verified', 'failed', 'unknown'}


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RolloutCliError('JSON 含有重複欄位。')
        result[key] = value
    return result


def _read_private_json(path, *, max_bytes, label):
    path = Path(path)
    try:
        parent_info = path.parent.lstat()
        if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.geteuid() or
                parent_info.st_mode & 0o077):
            raise RolloutCliError(f'{label} 必須位於目前使用者的 0700 私有目錄。')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_mode & 0o077 or info.st_size > max_bytes):
            os.close(fd)
            raise RolloutCliError(f'{label} 必須是目前使用者的 0600 私有一般檔案。')
        with os.fdopen(fd, 'rb') as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise RolloutCliError(f'{label} 超過大小限制。')
        return json.loads(raw, object_pairs_hook=_no_duplicate_keys,
                          parse_constant=lambda _value: (_ for _ in ()).throw(RolloutCliError('JSON 數字不正確。')))
    except RolloutCliError:
        raise
    except (OSError, ValueError, json.JSONDecodeError):
        raise RolloutCliError(f'{label} 無法安全讀取。') from None


def _verify_registry_path(path):
    path = Path(path)
    try:
        parent = path.parent.lstat()
        info = path.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077 or
                not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise RolloutCliError('registry 必須位於目前使用者的 0700 私有目錄，資料庫須為 0600。')
    except OSError:
        raise RolloutCliError('registry 無法安全讀取。') from None
    return path


def _verify_executable(entry):
    executable, expected_sha = entry['executable'], entry['sha256']
    path = Path(executable)
    if not path.is_absolute() or not SHA256.fullmatch(expected_sha):
        raise RolloutCliError('adapter 必須使用絕對路徑及 SHA-256 pin。')
    try:
        resolved_parent = path.parent.resolve(strict=True)
        parent_info = resolved_parent.lstat()
        resolved_path = resolved_parent / path.name
        if (path.resolve(strict=True) != resolved_path or not stat.S_ISDIR(parent_info.st_mode) or
                parent_info.st_uid != os.geteuid() or parent_info.st_mode & 0o077):
            raise RolloutCliError('adapter 必須位於目前使用者的私有目錄，且檔案本身不可為 symlink。')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_mode & 0o022 or not info.st_mode & 0o111 or
                    info.st_size <= 0 or info.st_size > MAX_EXECUTABLE_BYTES):
                raise RolloutCliError('adapter 必須是目前使用者擁有、可執行且不可由群組或其他人改寫的一般檔案。')
            digest = hashlib.sha256()
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_EXECUTABLE_BYTES:
                    raise RolloutCliError('adapter executable 超過大小限制。')
                digest.update(chunk)
        finally:
            os.close(fd)
    except RolloutCliError:
        raise
    except OSError:
        raise RolloutCliError('adapter executable 無法安全開啟。') from None
    if digest.hexdigest() != expected_sha:
        raise RolloutCliError('adapter executable SHA-256 與 allowlist 不符。')
    return path


def _load_allowlist(path, operation_id, rollout):
    value = _read_private_json(path, max_bytes=MAX_ALLOWLIST_BYTES, label='allowlist')
    if (not isinstance(value, dict) or set(value) != {'schema_version', 'operation_id', 'candidate_sha256',
                                                       'pilot_scope', 'targets'} or
            value.get('schema_version') != 1 or value.get('operation_id') != operation_id or
            not isinstance(value.get('candidate_sha256'), str) or
            not SHA256.fullmatch(value['candidate_sha256']) or
            value['candidate_sha256'] != rollout['candidate_id'] or not isinstance(value.get('targets'), dict) or
            not isinstance(value.get('pilot_scope'), list)):
        raise RolloutCliError('allowlist 必須 pin 住本次 operation ID 及完全相同的 candidate SHA-256。')
    try:
        pilot_scope = policy_module._scope(value['pilot_scope'])
    except policy_module.GateError as error:
        raise RolloutCliError(f'pilot_scope 不正確：{error}') from None
    queue_targets = {f"{item['site']}/{item['gateway']}" for item in rollout['items']}
    if not queue_targets or set(value['targets']) != queue_targets:
        raise RolloutCliError('allowlist targets 必須精確涵蓋本批已核准 site/gateway。')
    entries = {}
    for key, entry in value['targets'].items():
        if (not isinstance(entry, dict) or set(entry) != {'executable', 'sha256', 'scope'} or
                not isinstance(entry.get('executable'), str) or not isinstance(entry.get('sha256'), str) or
                not isinstance(entry.get('scope'), list)):
            raise RolloutCliError('每個 adapter allowlist 項目必須包含 executable、sha256 及 LAN scope。')
        try:
            scope = policy_module._scope(entry['scope'])
        except policy_module.GateError as error:
            raise RolloutCliError(f'{key} LAN scope 不正確：{error}') from None
        entries[key] = {'executable': str(_verify_executable(entry)),
                        'sha256': entry['sha256'], 'scope': list(scope)}
    rollout_scope = []
    for entry in entries.values():
        if set(rollout_scope).intersection(entry['scope']):
            raise RolloutCliError('不同 site/gateway 的 LAN scope 不可重疊。')
        rollout_scope.extend(entry['scope'])
    if set(pilot_scope).intersection(rollout_scope):
        raise RolloutCliError('pilot_scope 不可與 rollout target scope 重疊。')
    return value, entries, tuple(sorted(rollout_scope))


def _kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=0.2)
    except subprocess.TimeoutExpired:
        pass
    # The leader can exit while a child keeps the group alive. Give TERM a
    # short grace period, then kill the still-owned process group regardless.
    time.sleep(0.05)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        pass


def _launch(executable, expected_sha256, mode, payload, timeout, *, execution_lock_fd=None):
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                         separators=(',', ':'), allow_nan=False).encode() + b'\n'
    process = None
    selector = selectors.DefaultSelector()
    stdout, stderr = bytearray(), bytearray()
    try:
        # Recheck immediately before the launch; shell parsing and ambient user
        # credentials are deliberately excluded from the worker environment.
        _verify_executable({'executable': str(executable), 'sha256': expected_sha256})
        pass_fds = () if execution_lock_fd is None else (execution_lock_fd,)
        process = subprocess.Popen([str(executable), mode], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   close_fds=True, start_new_session=True,
                                   pass_fds=pass_fds,
                                   env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
        process.stdin.write(encoded)
        process.stdin.close()
        os.set_blocking(process.stdout.fileno(), False)
        os.set_blocking(process.stderr.fileno(), False)
        selector.register(process.stdout, selectors.EVENT_READ, stdout)
        selector.register(process.stderr, selectors.EVENT_READ, stderr)
        deadline = time.monotonic() + timeout
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_group(process)
                return None
            for key, _mask in selector.select(min(0.1, remaining)):
                chunk = os.read(key.fileobj.fileno(), 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                target = key.data
                target.extend(chunk)
                if len(target) > MAX_STREAM_BYTES:
                    _kill_group(process)
                    return None
            if process.poll() is not None and not selector.get_map():
                break
        try:
            return_code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            _kill_group(process)
            return None
        # A worker may not leave helpers running after its terminal response.
        _kill_group(process)
        if return_code != 0:
            return None
        try:
            result = json.loads(stdout, object_pairs_hook=_no_duplicate_keys,
                                parse_constant=lambda _value: (_ for _ in ()).throw(ValueError('invalid JSON number')))
        except (ValueError, json.JSONDecodeError, RolloutCliError):
            return None
        return result if isinstance(result, dict) else None
    except (OSError, BrokenPipeError, ValueError, subprocess.SubprocessError):
        if process is not None:
            _kill_group(process)
        return None
    finally:
        selector.close()
        if process is not None:
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            if process.poll() is None:
                _kill_group(process)


def _fresh_evidence(value, request, max_age=policy_module.DEFAULT_RECEIPT_MAX_AGE):
    if (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value)):
        return False
    now = time.time()
    return request['started_at'] <= value <= now and now - value <= max_age


def _target_evidence(actual_operation_id, target_scope, candidate_sha256, started_at,
                     rollout_deadline, operations_root, evidence_root):
    if not OPERATION_HEX32.fullmatch(actual_operation_id):
        raise policy_module.GateError('adapter 沒有回報真實 operation ID。')
    now = time.time()
    operation = policy_module.verify_operation_manifest(
        operations_root, actual_operation_id, candidate_sha256=candidate_sha256,
        terminal_state='committed', started_at=started_at, now=now)
    if operation['terminal_at'] > rollout_deadline:
        raise policy_module.GateError('operation 在 rollout window deadline 後才完成。')
    state = policy_module.RolloutStateStore(Path(evidence_root) / actual_operation_id)
    window = state.load_window(now=now)
    if (window.operation_id != actual_operation_id or window.candidate_sha256 != candidate_sha256 or
            window.deadline > rollout_deadline):
        raise policy_module.GateError('target evidence window 的 operation、candidate 或 deadline 不符。')
    receipt = state.load_receipt(window, operations_root, now=now)
    if (receipt.scope != tuple(sorted(target_scope)) or receipt.candidate_sha256 != candidate_sha256 or
            receipt.operation_id != actual_operation_id or receipt.verified_at < started_at or
            receipt.verified_at > rollout_deadline or receipt.manifest_sha256 != operation['manifest_sha256']):
        raise policy_module.GateError('target LAN receipt 的 operation、candidate、scope 或時間不符。')
    proof = {'operation_id': actual_operation_id, 'candidate_sha256': candidate_sha256,
             'scope': list(receipt.scope), 'started_at': started_at,
             'verified_at': receipt.verified_at, 'manifest_sha256': receipt.manifest_sha256,
             'evidence_sha256': list(receipt.evidence_sha256), 'window_digest': receipt.window_digest}
    return proof


def _verify_prior_targets(rollout, entries, candidate_sha256, rollout_deadline,
                          operations_root, evidence_root, active_ordinal):
    seen_operations = set()
    for ordinal, item in enumerate(rollout['items']):
        if ordinal >= active_ordinal:
            break
        if item['state'] != 'verified':
            raise RolloutCliError('前一站尚未完成可信 LAN 驗證。')
        actual_id = item.get('actual_operation_id')
        if actual_id in seen_operations:
            raise RolloutCliError('不同 queue target 不可重用 operation ID。')
        seen_operations.add(actual_id)
        target_scope = entries[f"{item['site']}/{item['gateway']}"]['scope']
        stored = item.get('result', {}).get('policy_evidence')
        if not isinstance(stored, dict) or stored.get('operation_id') != actual_id:
            raise RolloutCliError('前一站缺少可重驗的本機 policy evidence。')
        started_at = stored.get('started_at')
        if isinstance(started_at, bool) or not isinstance(started_at, (int, float)):
            raise RolloutCliError('前一站 evidence 缺少原始 rollout 開始時間。')
        try:
            fresh = _target_evidence(actual_id, target_scope, candidate_sha256, started_at,
                                     rollout_deadline, operations_root, evidence_root)
        except policy_module.GateError as error:
            raise RolloutCliError(f'前一站可信 evidence 已失效：{error}') from None
        if fresh != stored:
            raise RolloutCliError('前一站 registry evidence 與本機簽署 receipt 不一致。')


def _binding_targets(rollout, entries):
    targets = {}
    for item in rollout['items']:
        key = f"{item['site']}/{item['gateway']}"
        entry = entries.get(key)
        if entry is None:
            raise RolloutCliError('registry queue 與 pinned adapter targets 不同。')
        targets[key] = {'scope': list(entry['scope']), 'adapter_sha256': entry['sha256'],
                        'agent_id': item['agent_id']}
    if set(targets) != set(entries):
        raise RolloutCliError('registry queue 與 pinned adapter targets 不同。')
    return targets


def _blocked_before_apply(request, reason):
    return {'site': request['site'], 'gateway': request['gateway'],
            'agent_id': request['approved_agent_id'], 'operation_id': request['operation_id'],
            'evidence_at': time.time(), 'verified': False, 'state': 'blocked',
            'result': {'policy_bridge': reason}}


def _adapter_call(request, mode, entries, candidate_sha256, timeout, *, pilot_store,
                  pilot_scope, rollout_scope, operations_root, evidence_root,
                  registry, active_ordinal=None):
    target_key = f"{request['site']}/{request['gateway']}"
    entry = entries.get(target_key)
    if (entry is None or request.get('candidate_id') != candidate_sha256 or
            not isinstance(request.get('started_at'), (int, float))):
        return None
    try:
        # run_next keeps the host lock through this callback. Re-read the queue
        # under that lock so a caller that waited behind another process cannot
        # act on a stale ordinal/scope snapshot.
        rollout = registry.get_rollout(request['operation_id'])
        live_targets = _binding_targets(rollout, entries)
        active_ordinal = next((index for index, item in enumerate(rollout['items'])
                               if item['site'] == request['site'] and item['gateway'] == request['gateway'] and
                               item['state'] == 'running'), None)
        if (rollout['candidate_id'] != candidate_sha256 or active_ordinal is None or
                rollout['items'][active_ordinal]['agent_id'] != request['approved_agent_id']):
            return None
    except (RolloutCliError, registry_module.RegistryError):
        return None
    executable = _verify_executable(entry)
    now = time.time()
    prior_targets_valid = True
    window = None
    try:
        window = pilot_store.load_window(now=request['started_at'] if mode == 'reconcile' else now)
        if mode == 'apply':
            _verify_prior_targets(rollout, entries, candidate_sha256, window.deadline,
                                  operations_root, evidence_root, active_ordinal)
        else:
            try:
                _verify_prior_targets(rollout, entries, candidate_sha256, window.deadline,
                                      operations_root, evidence_root, active_ordinal)
            except RolloutCliError:
                # Reconcile remains available for cleanup after evidence expires,
                # but it can no longer promote this queue item.
                prior_targets_valid = False
    except (policy_module.GateError, RolloutCliError):
        if mode == 'apply':
            return _blocked_before_apply(request, 'pilot_window_or_prior_evidence_invalid')
        return None
    try:
        if mode == 'apply':
            pilot_store.bind_rollout(window, operations_root,
                                     rollout_operation_id=request['operation_id'],
                                     candidate_sha256=candidate_sha256,
                                     pilot_scope=pilot_scope, rollout_scope=rollout_scope,
                                     target_bindings=live_targets,
                                     now=now)
        else:
            pilot_store.preflight_rollout(window, operations_root,
                                          rollout_operation_id=request['operation_id'],
                                          candidate_sha256=candidate_sha256,
                                          pilot_scope=pilot_scope, rollout_scope=rollout_scope,
                                          target_bindings=live_targets,
                                          now=now, allow_expired=True,
                                          started_at=request['started_at'])
    except policy_module.GateError:
        return None
    deadline = window.deadline
    if mode == 'apply':
        remaining = deadline - time.time()
        if remaining < 0.1:
            return None
        timeout = min(timeout, remaining)
    scope = {'site': request['site'], 'gateway': request['gateway'],
             'agent_id': request['approved_agent_id']}
    payload = {'protocol': PROTOCOL, 'mode': mode,
               'rollout_operation_id': request['operation_id'],
               'candidate_sha256': candidate_sha256, 'scope': scope,
               'started_at': request['started_at'], 'deadline': deadline}
    lock_fd = request.get('execution_lock_fd')
    if lock_fd is not None and (isinstance(lock_fd, bool) or not isinstance(lock_fd, int) or lock_fd < 0):
        return None
    result = _launch(executable, entry['sha256'], mode, payload, timeout,
                     execution_lock_fd=lock_fd)
    if result is None or set(result) != WORKER_RESULT_KEYS or result.get('schema_version') != 1:
        return None
    actual_id = result.get('actual_operation_id')
    evidence_at = result.get('evidence_at')
    if (not isinstance(actual_id, str) or not OPERATION_HEX32.fullmatch(actual_id) or
            not isinstance(result.get('verified'), bool) or not isinstance(result.get('result'), dict)):
        return None
    identity_ok = (result.get('candidate_sha256') == candidate_sha256 and result.get('scope') == scope)
    worker_state = result.get('terminal_state')
    readiness, rollback = result.get('readiness'), result.get('rollback')
    base = {'site': request['site'], 'gateway': request['gateway'],
            'agent_id': request['approved_agent_id'], 'operation_id': actual_id,
            'evidence_at': now, 'verified': False, 'result': {}}
    if (not identity_ok or worker_state not in WORKER_STATES or readiness not in READINESS or
            rollback not in ROLLBACK):
        return {**base, 'state': 'blocked',
                'result': {'policy_bridge': 'adapter_candidate_scope_or_terminal_mismatch'}}
    if worker_state == 'blocked':
        return {**base, 'state': 'blocked', 'result': {'policy_bridge': 'adapter_blocked'}}
    if worker_state == 'verified' and not prior_targets_valid:
        return {**base, 'state': 'blocked', 'result': {'policy_bridge': 'prior_target_evidence_invalid'}}
    if worker_state == 'rollback':
        try:
            operation = policy_module.verify_operation_manifest(
                operations_root, actual_id, candidate_sha256=candidate_sha256,
                terminal_state='rollback', started_at=request['started_at'], now=time.time())
        except policy_module.GateError:
            return None
        return {**base, 'state': 'rollback', 'evidence_at': operation['terminal_at'],
                'result': {'policy_evidence': {'operation_id': actual_id,
                          'candidate_sha256': candidate_sha256,
                          'phase': operation['phase'], 'rollback_state': operation['rollback_state'],
                          'manifest_sha256': operation['manifest_sha256'],
                          'terminal_at': operation['terminal_at']}}}
    if (mode == 'reconcile' and time.time() >= deadline) or worker_state != 'verified':
        return {**base, 'state': 'blocked', 'result': {'policy_bridge': 'deadline_or_terminal_state_blocked'}}
    if not _fresh_evidence(evidence_at, request) or evidence_at >= deadline:
        return None
    try:
        proof = _target_evidence(actual_id, entry['scope'], candidate_sha256,
                                 request['started_at'], deadline, operations_root, evidence_root)
    except policy_module.GateError:
        return None
    return {**base, 'state': 'verified', 'evidence_at': proof['verified_at'],
            'verified': True, 'result': {'policy_evidence': proof}}


def _verify_private_directory(path, label):
    path = Path(path)
    try:
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise RolloutCliError(f'{label} 必須是目前使用者擁有的 0700 私有目錄。')
    except RolloutCliError:
        raise
    except OSError:
        raise RolloutCliError(f'{label} 無法安全讀取。') from None
    return path


def run_rollout(registry_path, allowlist_path, operation_id, *, pilot_state,
                operations_root, evidence_root, timeout=MAX_TIMEOUT):
    """Run at most one queued target, resuming a running target through reconcile."""
    if (not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or
            not math.isfinite(timeout) or not 0.1 <= timeout <= MAX_TIMEOUT):
        raise RolloutCliError(f'timeout 必須介乎 0.1 至 {MAX_TIMEOUT:g} 秒。')
    if not isinstance(operation_id, str) or not OPERATION_ID.fullmatch(operation_id):
        raise RolloutCliError('operation ID 格式不正確。')
    registry_path = _verify_registry_path(registry_path)
    registry = registry_module.GatewayRegistry(registry_path)
    rollout = registry.get_rollout(operation_id)
    allowlist, entries, rollout_scope = _load_allowlist(allowlist_path, operation_id, rollout)
    candidate = allowlist['candidate_sha256']
    operations_root = Path(operations_root)
    evidence_root = _verify_private_directory(evidence_root, 'evidence root')
    try:
        pilot_store = policy_module.RolloutStateStore(pilot_state)
    except policy_module.GateError as error:
        raise RolloutCliError(f'pilot state 無法安全載入：{error}') from None
    active_index = next((index for index, item in enumerate(rollout['items'])
                         if item['state'] == 'running'), None)
    if active_index is None:
        active_index = next((index for index, item in enumerate(rollout['items'])
                             if item['state'] == 'pending'), None)
    if active_index is None:
        return rollout
    active = rollout['items'][active_index]
    if active['state'] == 'pending':
        try:
            window = pilot_store.load_window()
            pilot_store.preflight_rollout(window, operations_root,
                                          rollout_operation_id=operation_id,
                                          candidate_sha256=candidate,
                                          pilot_scope=allowlist['pilot_scope'],
                                          rollout_scope=rollout_scope,
                                          target_bindings=_binding_targets(rollout, entries))
        except policy_module.GateError as error:
            raise RolloutCliError(f'pilot receipt gate 拒絕 queued 項：{error}') from None
        if window.deadline - time.time() < 0.1:
            raise RolloutCliError('pilot rollout window 剩餘時間不足，尚未 claim queue 項。')

    def apply(request):
        return _adapter_call(request, 'apply', entries, candidate, float(timeout),
                             pilot_store=pilot_store, pilot_scope=allowlist['pilot_scope'],
                             rollout_scope=rollout_scope, operations_root=operations_root,
                             evidence_root=evidence_root, registry=registry)

    def reconcile(request):
        return _adapter_call(request, 'reconcile', entries, candidate, float(timeout),
                             pilot_store=pilot_store, pilot_scope=allowlist['pilot_scope'],
                             rollout_scope=rollout_scope, operations_root=operations_root,
                             evidence_root=evidence_root, registry=registry)

    return registry.run_next(operation_id, adapter=apply, reconcile=reconcile)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Run one locally pinned gateway rollout step.')
    parser.add_argument('--registry', required=True, help='current-user private registry SQLite file')
    parser.add_argument('--allowlist', required=True, help='0600 JSON allowlist in a 0700 directory')
    parser.add_argument('--pilot-state', required=True, help='HMAC-signed first pilot state directory')
    parser.add_argument('--operations-root', required=True, help='private dnscomplex operation manifests')
    parser.add_argument('--evidence-root', required=True, help='private per-operation HMAC evidence stores')
    parser.add_argument('operation_id')
    args = parser.parse_args(argv)
    try:
        result = run_rollout(args.registry, args.allowlist, args.operation_id,
                             pilot_state=args.pilot_state,
                             operations_root=args.operations_root,
                             evidence_root=args.evidence_root)
    except (RolloutCliError, registry_module.RegistryError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    if result['state'] == 'halted':
        return 1
    if any(item['state'] == 'running' for item in result['items']):
        return 3
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
