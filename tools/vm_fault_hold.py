#!/usr/bin/env python3
"""Private Linux VM fault-injection seam for operation-recovery acceptance.

This tool only arms a temporary systemd drop-in and waits for a real operation
to reach a verified interruption point. It never creates an operation or
reboots a machine. Use only on the disposable acceptance VM.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

OPERATIONS = Path('/var/lib/dnscomplex-operations')
RESTORE = Path('/var/lib/dnscomplex-restore')
HELPER = Path('/usr/local/libexec/dnscomplex-operation')
DROPIN = Path('/etc/systemd/system/dnscomplex-operation@.service.d/90-acceptance-hold.conf')
HOLD_DIR = Path('/run/dnscomplex-acceptance-hold')


def checkpoint_for(function, event, local, target):
    """Return a hold label only at the two exact, verified Python boundaries."""
    oid = local.get('oid')
    if function == 'manager':
        values = local.get('args', ())
        if values:
            oid = Path(values[0]).name
    if oid != target['operation_id']:
        return None
    if target['checkpoint'] == 'prepared':
        if function == 'prepare' and event == 'return':
            return 'prepared'
        return None
    if target['checkpoint'] == 'precommit':
        if (function == 'manager' and event == 'return' and
                local.get('function') == 'operation_postcheck_cmd' and
                local.get('return') == 0):
            return 'precommit'
    return None


def private_json(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError(f'{path} must be an owned private regular file')
    if info.st_size > 1024 * 1024:
        raise ValueError(f'{path} exceeds evidence bound')
    return json.loads(path.read_text())


def operation(oid):
    if len(oid) != 32 or any(ch not in '0123456789abcdef' for ch in oid):
        raise ValueError('operation ID must be a real 32-character lowercase hex ID')
    directory = OPERATIONS / oid
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('operation directory must be owned and private')
    record = private_json(directory / 'manifest.json')
    if (record.get('schema_version') != 1 or record.get('id') != oid or
            record.get('owner_unit') != f'dnscomplex-operation@{oid}.service' or
            record.get('action') not in ('set-update-time', 'set-local-host', 'set-socks', 'set-egress') or
            record.get('phase') not in ('queued', 'preparing', 'prepared', 'applying')):
        raise ValueError('operation identity, action, owner or phase is not eligible')
    return record


def helper_sha256():
    digest = hashlib.sha256()
    with HELPER.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def checkpoint_evidence(target, record):
    oid = target['operation_id']
    if record.get('id') != oid or record.get('action') != target['action']:
        raise ValueError('operation identity/action changed')
    journal = RESTORE / ('transaction.op.' + oid)
    info = journal.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('real private operation recovery journal is required')
    if target['checkpoint'] == 'prepared':
        if record.get('phase') != 'prepared':
            raise ValueError('operation did not remain at the prepared checkpoint')
        return
    if record.get('phase') != 'applying':
        raise ValueError('operation did not remain in the applying phase')
    snapshots = record.get('snapshots')
    if not isinstance(snapshots, dict) or not snapshots:
        raise ValueError('precommit checkpoint has no real baseline snapshots')
    # tree_digest is evaluated by sitecustomize from the actual helper globals;
    # this outer collector only verifies the helper's independently written hit.


def render_sitecustomize():
    return '''\
import json, os, signal, sys, time
import hashlib
from pathlib import Path

ROOT = Path('/run/dnscomplex-acceptance-hold')
HELPER = '/usr/local/libexec/dnscomplex-operation'
try:
    HELPER_SHA256 = hashlib.sha256(Path(HELPER).read_bytes()).hexdigest()
except OSError:
    HELPER_SHA256 = None
TRIGGERED = False

def read_target():
    path = ROOT / 'target.json'
    try:
        value = json.loads(path.read_text())
        return value if value.get('operation_id') and value.get('checkpoint') else None
    except (OSError, ValueError):
        return None

def trace(frame, event, arg):
    global TRIGGERED
    if TRIGGERED or frame.f_globals.get('__file__') != HELPER:
        return trace
    target = read_target()
    if not target or target.get('helper_sha256') != HELPER_SHA256:
        return trace
    local = frame.f_locals
    oid = local.get('oid')
    if frame.f_code.co_name == 'manager':
        values = local.get('args', ())
        if values:
            oid = Path(values[0]).name
    if oid != target['operation_id']:
        return trace
    hit = None
    if target['checkpoint'] == 'prepared' and frame.f_code.co_name == 'prepare' and event == 'return':
        hit = 'prepared'
    elif (target['checkpoint'] == 'precommit' and frame.f_code.co_name == 'manager' and
          event == 'return' and local.get('function') == 'operation_postcheck_cmd' and arg == 0):
        hit = 'precommit'
    if hit:
        helper = sys.modules.get('__main__')
        if helper is None:
            return trace
        record = helper.record(oid)
        journal = helper.RESTORE / ('transaction.op.' + oid)
        if record.get('action') != target['action'] or not journal.is_dir():
            return trace
        if hit == 'prepared' and record.get('phase') != 'prepared':
            return trace
        if hit == 'precommit':
            if record.get('phase') != 'applying' or not record.get('snapshots'):
                return trace
            changed = False
            for path, digest in record['snapshots'].items():
                try:
                    if helper.tree_digest(Path(path)) != digest:
                        changed = True
                        break
                except (OSError, ValueError):
                    changed = True
                    break
            if not changed:
                return trace
        marker = ROOT / 'held.json'
        temporary = ROOT / '.held.tmp'
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump({'operation_id': oid, 'action': target['action'],
                       'checkpoint': hit, 'pid': os.getpid(),
                       'phase': record['phase'], 'journal': str(journal)}, stream)
            stream.write('\\n'); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, marker)
        fd = os.open(ROOT, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
        TRIGGERED = True
        os.kill(os.getpid(), signal.SIGSTOP)
    return trace

sys.settrace(trace)
'''


def atomic_private(path, content):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid():
        raise ValueError(f'{path.parent} must be an owned real directory')
    temporary = path.with_name('.' + path.name + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temporary.unlink(missing_ok=True)


def arm(oid, action, checkpoint):
    if len(oid) != 32 or any(ch not in '0123456789abcdef' for ch in oid):
        raise ValueError('operation ID must be a real 32-character lowercase hex ID')
    if action not in ('set-update-time', 'set-local-host', 'set-socks', 'set-egress'):
        raise ValueError('unsupported mutation action')
    if (OPERATIONS / oid).exists():
        existing = operation(oid)
        if existing['phase'] not in ('queued', 'preparing') or existing['action'] != action:
            raise ValueError('existing operation is not an eligible real operation')
    if checkpoint not in ('prepared', 'precommit'):
        raise ValueError('unsupported checkpoint')
    target = {'operation_id': oid, 'action': action, 'checkpoint': checkpoint,
              'helper_sha256': helper_sha256()}
    if DROPIN.exists() or DROPIN.is_symlink() or HOLD_DIR.exists() or HOLD_DIR.is_symlink():
        raise ValueError('an acceptance hold is already armed')
    HOLD_DIR.mkdir(mode=0o700)
    try:
        (HOLD_DIR / 'sitecustomize.py').write_text(render_sitecustomize())
        os.chmod(HOLD_DIR / 'sitecustomize.py', 0o600)
        atomic_private(HOLD_DIR / 'target.json', json.dumps(target) + '\n')
        content = ('[Service]\nEnvironment="PYTHONPATH=' + str(HOLD_DIR) + '"\n')
        atomic_private(DROPIN, content)
        subprocess.run(['systemctl', 'daemon-reload'], check=True, timeout=15)
    except BaseException:
        if DROPIN.exists() and not DROPIN.is_symlink():
            DROPIN.unlink()
        import shutil
        shutil.rmtree(HOLD_DIR, ignore_errors=True)
        try:
            subprocess.run(['systemctl', 'daemon-reload'], check=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass
        raise
    return target


def wait(oid, timeout):
    deadline = time.monotonic() + timeout
    marker = HOLD_DIR / 'held.json'
    while time.monotonic() < deadline:
        if marker.exists():
            value = private_json(marker)
            if value.get('operation_id') != oid:
                raise ValueError('hold marker belongs to another operation')
            record = operation(oid)
            target = private_json(HOLD_DIR / 'target.json')
            checkpoint_evidence(target, record)
            expected = target['checkpoint']
            if value.get('checkpoint') != expected or value.get('action') != target['action']:
                raise ValueError('hold marker does not match requested checkpoint')
            return value
        time.sleep(0.02)
    raise TimeoutError('operation did not reach the requested real checkpoint')


def disarm():
    if DROPIN.is_symlink() or (DROPIN.exists() and not DROPIN.is_file()):
        raise ValueError('unsafe acceptance drop-in path')
    if DROPIN.exists():
        DROPIN.unlink()
    if HOLD_DIR.is_symlink() or (HOLD_DIR.exists() and not HOLD_DIR.is_dir()):
        raise ValueError('unsafe acceptance hold path')
    if HOLD_DIR.exists():
        import shutil
        shutil.rmtree(HOLD_DIR)
    subprocess.run(['systemctl', 'daemon-reload'], check=True, timeout=15)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    arm_parser = commands.add_parser('arm', help='arm a real operation checkpoint before starting it')
    arm_parser.add_argument('--operation-id', required=True)
    arm_parser.add_argument('--action', choices=('set-update-time', 'set-local-host', 'set-socks', 'set-egress'), required=True)
    arm_parser.add_argument('--checkpoint', choices=('prepared', 'precommit'), required=True)
    wait_parser = commands.add_parser('wait', help='wait for the verified operation checkpoint')
    wait_parser.add_argument('--operation-id', required=True)
    wait_parser.add_argument('--timeout', type=int, default=120)
    commands.add_parser('disarm', help='remove the temporary fault-injection seam')
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.error('run as root only on the disposable Linux acceptance VM')
    try:
        if args.command == 'arm':
            print(json.dumps({'status': 'ARMED', **arm(args.operation_id, args.action, args.checkpoint)}))
        elif args.command == 'wait':
            if not 1 <= args.timeout <= 600:
                raise ValueError('timeout must be 1..600 seconds')
            print(json.dumps({'status': 'HELD', **wait(args.operation_id, args.timeout)}))
        else:
            disarm()
            print(json.dumps({'status': 'DISARMED'}))
        return 0
    except (OSError, ValueError, KeyError, TimeoutError, subprocess.SubprocessError) as exc:
        print(json.dumps({'status': 'FAIL', 'error': str(exc)}), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
