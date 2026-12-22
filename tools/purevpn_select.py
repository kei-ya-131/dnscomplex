#!/usr/bin/env python3
"""Catalog, test evidence and bounded jobs for the authenticated dnscomplex picker."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path('/var/lib/dnscomplex-purevpn-selector')
CATALOG = Path('/var/lib/dnscomplex-purevpn/candidates.json')
CONFIG = Path('/etc/dnscomplex/config.env')
UNIT = 'dnscomplex-purevpn-selection.service'
PROFILES = {'ai': {'US', 'JP', 'TW', 'GB', 'AU'}, 'cn': {'CN'}}
SERVICES = {'openai': 'OpenAI API', 'chatgpt': 'ChatGPT', 'claude': 'Claude'}
HOST = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:ptoserver\.com|pointtoserver\.com|dnsdialer\.com)')
FRESH = 600
NODE_BUDGET = 70
REPORT_LIMIT = 2 * 1024 * 1024
JOB_RETENTION = 7 * 24 * 60 * 60
JOB_LIMIT = 64


class Reject(Exception):
    pass


def read_bytes(path, limit=262144):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('invalid file')
        data = file.read(limit + 1)
        if len(data) > limit:
            raise ValueError('file too large')
        return data


def atomic(path, value):
    fd, name = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as file:
            file.write(value)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
        sync_dir(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_json(path, limit=262144):
    return json.loads(read_bytes(path, limit))


def save(path, value):
    atomic(path, (json.dumps(value, ensure_ascii=False) + '\n').encode())


def load_config():
    sys.path.insert(0, '/usr/local/lib/dnscomplex-config')
    from candidate import ALLOWED_KEYS, parse_env_file
    values = parse_env_file(str(CONFIG), ALLOWED_KEYS)
    if any(str(value).startswith('secret://') for value in values.values()):
        from secret_store import resolve_config
        return resolve_config(values, CONFIG.parent / 'secrets')
    return values


def fingerprint(profile, cfg):
    values = [cfg.get(profile.upper() + suffix) for suffix in ('_IPSEC_SERVER', '_IPSEC_USERNAME', '_IPSEC_PASSWORD', '_EGRESS_MODE')]
    return hashlib.sha256(json.dumps(values + [cfg.get('IPSEC_REMOTE_ID')]).encode()).hexdigest()


def catalog():
    source = read_json(CATALOG)
    if source.get('version') != 1 or not isinstance(source.get('candidates'), list) or len(source['candidates']) > 512:
        raise Reject('節點清單格式不正確。')
    seen = set()
    entries = []
    for item in source['candidates']:
        if not isinstance(item, dict):
            raise Reject('節點清單格式不正確。')
        profile, region, city, host = (item.get(key) for key in ('profile', 'region', 'city', 'hostname'))
        if profile == 'custom':
            continue  # Managed only through the dedicated region picker.
        if (not all(isinstance(value, str) for value in (profile, region, city, host)) or
                region not in PROFILES.get(profile, ()) or not HOST.fullmatch(host) or
                not city or len(city) > 80 or not city.isprintable() or (profile, host) in seen):
            raise Reject('節點清單含有不合規的地區或主機。')
        seen.add((profile, host))
        entries.append({'profile': profile, 'region': region, 'city': city, 'hostname': host})
    now = load_config()
    return {'collected_at': source.get('collected_at'), 'candidates': entries,
            'current': {p: {'hostname': now.get(f'{p.upper()}_IPSEC_SERVER'), 'mode': now.get(f'{p.upper()}_EGRESS_MODE', 'ipsec')} for p in PROFILES},
            'services': [{'id': k, 'label': v} for k, v in SERVICES.items()]}


def state_path(profile):
    if profile not in PROFILES:
        raise Reject('請選擇 AI 或 CN。')
    return ROOT / (profile + '.json')


def job_path(job_id, profile):
    if not valid_job_id(job_id) or profile not in PROFILES:
        raise Reject('背景工作編號不正確。')
    base = ROOT / 'jobs'
    directory = base / job_id
    for path in (ROOT, base, directory):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise Reject('背景工作路徑不正確。')
    return directory / (profile + '.json')


def valid_job_id(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{32}', value) is not None


def save_job(job):
    if not isinstance(job, dict) or not valid_job_id(job.get('id')):
        raise Reject('背景工作編號不正確。')
    job = {**job, 'created_at': job.get('created_at', time.time())}
    try:
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not stat.S_ISDIR(ROOT.lstat().st_mode):
            raise Reject('背景工作路徑不正確。')
        base = ROOT / 'jobs'
        base.mkdir(mode=0o700, exist_ok=True)
        if not stat.S_ISDIR(base.lstat().st_mode):
            raise Reject('背景工作路徑不正確。')
    except OSError:
        raise Reject('背景工作路徑不正確。') from None
    directory = base / job['id']
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise Reject('背景工作路徑不正確。')
    save(directory / 'job.json', job)
    save(ROOT / 'job.json', job)
    prune_jobs(protected=(job['id'],))


def prune_jobs(now=None, protected=()):
    """Keep at most 64 recent job snapshots; never delete a known active job."""
    now = time.time() if now is None else now
    base = ROOT / 'jobs'
    try:
        base_info = base.lstat()
    except FileNotFoundError:
        return []
    except OSError:
        return []
    if not stat.S_ISDIR(base_info.st_mode):
        return []
    protected = {job_id for job_id in protected if valid_job_id(job_id)}
    try:
        active = job_active()
    except (OSError, subprocess.SubprocessError):
        # If activity cannot be determined, retain snapshots for a later cleanup.
        return []
    if active:
        try:
            current = read_json(ROOT / 'job.json', REPORT_LIMIT)
        except (OSError, ValueError, TypeError):
            return []
        active_id = current.get('id') if isinstance(current, dict) else None
        if not valid_job_id(active_id):
            return []
        protected.add(active_id)

    entries = []
    try:
        children = list(base.iterdir())
    except OSError:
        return []
    for child in children:
        if not valid_job_id(child.name):
            continue
        try:
            info = child.lstat()
            if not stat.S_ISDIR(info.st_mode):
                continue
            metadata = read_json(child / 'job.json', REPORT_LIMIT)
            created_at = metadata.get('created_at') if isinstance(metadata, dict) else None
            if not isinstance(created_at, (int, float)) or not 0 <= created_at <= now + 300:
                created_at = info.st_mtime
        except (OSError, ValueError, TypeError):
            try:
                created_at = child.lstat().st_mtime
            except OSError:
                continue
        entries.append((child.name, float(created_at)))

    removed = []
    retained = []
    for job_id, created_at in entries:
        if now - created_at > JOB_RETENTION and job_id not in protected:
            try:
                shutil.rmtree(base / job_id)
                removed.append(job_id)
            except OSError:
                retained.append((job_id, created_at))
        else:
            retained.append((job_id, created_at))

    protected_entries = [entry for entry in retained if entry[0] in protected]
    ordinary = sorted((entry for entry in retained if entry[0] not in protected),
                      key=lambda entry: (entry[1], entry[0]), reverse=True)
    keep_count = max(JOB_LIMIT - len(protected_entries), 0)
    keep = {entry[0] for entry in protected_entries + ordinary[:keep_count]}
    for job_id, _created_at in retained:
        if job_id not in keep:
            try:
                shutil.rmtree(base / job_id)
                removed.append(job_id)
            except OSError:
                pass
    return sorted(removed)


def save_report(profile, value):
    save(state_path(profile), value)
    if value.get('job_id'):
        path = job_path(value['job_id'], profile)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        save(path, value)


def idle():
    return {'state': 'idle', 'results': [], 'recommended': None, 'services': [], 'message': ''}


def status(profile, public=True, job_id=None):
    try:
        value = read_json(job_path(job_id, profile) if job_id else state_path(profile), REPORT_LIMIT)
    except FileNotFoundError:
        value = idle()
    if not public:
        return value
    allowed = ('state', 'results', 'recommended', 'services', 'message', 'tested_at', 'completed', 'total',
               'job_id', 'current_profile', 'current_hostname', 'estimate_seconds')
    result = {key: value[key] for key in allowed if key in value}
    now = time.time()
    if 'results' in value:
        results = []
        for item in value['results']:
            tested_at = item.get('tested_at', value.get('tested_at', 0))
            fresh = isinstance(tested_at, (int, float)) and 0 <= now - tested_at <= FRESH
            results.append({**item, 'fresh': fresh,
                            'expires_at': tested_at + FRESH if isinstance(tested_at, (int, float)) else None})
        result['results'] = results
        eligible = [item for item in results if item.get('passed') is True and item['fresh'] and
                    (profile != 'cn' or item.get('country') == 'CN')]
        result['recommended'] = eligible[0]['hostname'] if eligible else None
    if value.get('state') == 'ready' and time.time() - value.get('tested_at', 0) > FRESH:
        result.update(message='部分或全部實測結果已過期，請重測欲套用的節點。')
    if (ROOT / 'recovery').exists() and value.get('state') not in ('applying',):
        result.update(state='recovery-required', recommended=None, message='有未確認的套用回復，暫停新操作。')
    return result


def rank_results(profile, candidates, results, services, now=None):
    """Order candidates by region policy, fresh evidence, service stability and latency."""
    now = time.time() if now is None else now
    by_host = {item.get('hostname'): item for item in results}
    allowed = PROFILES[profile]

    def key(candidate):
        result = by_host.get(candidate['hostname'], {})
        policy_ok = result.get('country') in allowed
        tested_at = result.get('tested_at', 0)
        fresh = 0 <= now - tested_at <= FRESH
        attempts = result.get('attempts') or []
        relevant = [item for item in attempts if not services or item.get('service') in services]
        successes = result.get('successes') or []
        rate = len([item for item in successes if not services or item in services]) / max(len(relevant), 1)
        latency = result.get('latency_ms') if isinstance(result.get('latency_ms'), (int, float)) else float('inf')
        return (not policy_ok, not (result.get('passed') is True and fresh), not fresh, -rate,
                latency, candidate.get('city', ''), candidate['hostname'])

    ranked = []
    for candidate in sorted(candidates, key=key):
        result = by_host.get(candidate['hostname'], {})
        tested_at = result.get('tested_at', 0)
        ranked.append({**candidate, 'fresh': bool(result) and 0 <= now - tested_at <= FRESH,
                       'service_rate': len(result.get('successes', [])) / max(len(result.get('attempts', [])), 1) if result else None,
                       'latency_ms': result.get('latency_ms'),
                       'passed': result.get('passed') is True and result.get('country') in allowed})
    return ranked


def job_active():
    result = subprocess.run(['/usr/bin/systemctl', 'show', '--value', '-p', 'ActiveState', UNIT],
                            text=True, capture_output=True, timeout=5)
    return result.stdout.strip() in {'active', 'activating', 'reloading', 'deactivating'}


def eligible(payload, action):
    if not isinstance(payload, dict):
        raise Reject('要求格式不正確。')
    profile = payload.get('profile')
    if not isinstance(profile, str) or profile not in PROFILES:
        raise Reject('請選擇 AI 或 CN。')
    candidates = catalog()['candidates']
    cfg = load_config()
    if action == 'test':
        scope = payload.get('scope', 'selected')
        if scope not in ('selected', 'filtered', 'all'):
            raise Reject('請選擇有效的實測範圍。')
        requested = payload.get('services')
        if (not isinstance(requested, list) or len(requested) > len(SERVICES) or
                any(not isinstance(key, str) or key not in SERVICES for key in requested) or
                len(set(requested)) != len(requested) or (bool(requested) != (scope == 'all' or profile == 'ai'))):
            raise Reject('請選擇有效的 AI 測試服務。')
        runs = []
        for target in PROFILES if scope == 'all' else (profile,):
            if cfg.get(f'{target.upper()}_EGRESS_MODE', 'ipsec') != 'ipsec':
                raise Reject(f'請先將 {target.upper()} 分流設為 IPsec。')
            rows = [c for c in candidates if c['profile'] == target]
            choices = {c['hostname'] for c in rows}
            if scope == 'selected':
                hosts = payload.get('hostnames')
                if (not isinstance(hosts, list) or not hosts or len(hosts) > len(choices) or
                        any(not isinstance(h, str) or h not in choices for h in hosts) or len(set(hosts)) != len(hosts)):
                    raise Reject('請從此分流的清單選擇不同節點。')
            elif scope == 'filtered':
                region, city = payload.get('region', ''), payload.get('city', '')
                if not isinstance(region, str) or not isinstance(city, str) or len(city) > 80:
                    raise Reject('請選擇有效的地區和城市。')
                hosts = [c['hostname'] for c in rows if (not region or c['region'] == region) and (not city or c['city'] == city)]
            else:
                hosts = [c['hostname'] for c in rows]
            runs.append({'profile': target, 'hostnames': hosts, 'services': requested if target == 'ai' else [],
                         'proof': fingerprint(target, cfg)})
        if not any(run['hostnames'] for run in runs):
            raise Reject('目前範圍沒有候選節點。')
        return {'profile': profile, 'runs': runs}
    if cfg.get(f'{profile.upper()}_EGRESS_MODE', 'ipsec') != 'ipsec':
        raise Reject('請先將選中的分流設為 IPsec。')
    choices = {c['hostname'] for c in candidates if c['profile'] == profile}
    hostname = payload.get('hostname')
    evidence = status(profile, public=False)
    age = time.time() - evidence.get('tested_at', 0)
    if (not isinstance(hostname, str) or hostname not in choices or evidence.get('state') not in ('ready', 'applied', 'rolled-back') or
            not 0 <= age <= FRESH or evidence.get('proof') != fingerprint(profile, cfg) or
            not any(item.get('hostname') == hostname and item.get('passed') is True and
                    0 <= time.time() - item.get('tested_at', evidence.get('tested_at', 0)) <= FRESH and
                    (profile != 'cn' or item.get('country') == 'CN') for item in evidence.get('results', []))):
        raise Reject('測試證據已失效或節點未通過，請重新實測。')
    return {'profile': profile, 'hostname': hostname, 'services': evidence['services'],
            'proof': fingerprint(profile, cfg), 'evidence': evidence}


def admit(action, raw):
    if (ROOT / 'recovery').exists():
        raise Reject('有待回復的套用操作，暫停新操作。')
    with (ROOT / 'admission.lock').open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if job_active():
            raise Reject('有節點實測或套用正在執行。')
        # Preparation is inert until the atomic rename to `recovery`.
        if (ROOT / 'recovery-preparing').is_dir():
            shutil.rmtree(ROOT / 'recovery-preparing')
        job = eligible(raw, action)
        job['id'] = secrets.token_hex(16)
        job['action'] = action
        profile = job['profile']
        runs = job.get('runs', [])
        total = sum(len(run['hostnames']) for run in runs)
        targets = [run['profile'] for run in runs] if action == 'test' else [profile]
        job['estimate_seconds'] = total * (NODE_BUDGET + 15) if runs else 480
        save_job(job)
        if action == 'test':
            for run in runs:
                save_report(run['profile'], {**idle(), 'job_id': job['id'], 'state': 'testing', 'services': run['services'],
                                             'completed': 0, 'total': total, 'estimate_seconds': job['estimate_seconds'],
                                             'message': '等待背景實測。'})
        else:
            save_report(profile, {**job['evidence'], 'job_id': job['id'], 'state': 'applying', 'message': '背景套用工作已啟動。'})
        path = str(Path(__file__).resolve())
        try:
            subprocess.run(['/usr/bin/systemd-run', '--quiet', '--collect', '--no-block', '--unit=' + UNIT,
                            '-p', 'Type=exec', '-p', f'RuntimeMaxSec={60 + total * (NODE_BUDGET + 15) if runs else 480}',
                            '-p', 'TimeoutStopSec=70',
                            '-p', f'ExecStopPost=/usr/bin/python3 {path} recover {job["id"]}',
                            '/usr/bin/python3', path, 'work', job['id']], check=True, timeout=10,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            for target in targets:
                save_report(target, {**idle(), 'job_id': job['id'], 'state': 'failed', 'message': '無法啟動背景工作。'})
            raise Reject('暫時無法啟動背景工作。') from None
    return {'state': 'accepted', 'job_id': job['id'], 'total': total,
            'estimate_seconds': job['estimate_seconds']} if action == 'test' else {'state': 'accepted', 'job_id': job['id']}


def continuous_ike(before, after, started):
    if before == after:
        return True
    if before.keys() != after.keys():
        return False
    changed = [profile for profile in before if before[profile] != after[profile]]
    for profile in changed:
        old, new = before[profile], after[profile]
        if old['id'] == new['id'] or any(old[key] != new[key] for key in ('name', 'vip', 'peer')):
            return False
    # A candidate cannot write this unit's journal. Only the host charon can
    # confirm that a new IKE identity is a rekey of the same running path.
    log = subprocess.run(['/usr/bin/journalctl', '--unit=strongswan-starter.service', '--identifier=charon',
                          f'--since=@{started:.6f}', '--grep=IKE_SA .* rekeyed between', '--output=cat',
                          '--no-pager', '--lines=32'], capture_output=True, text=True, timeout=4)
    if log.returncode != 0:
        return False
    return all(re.search(rf'\bIKE_SA {re.escape(sa["name"])}\[{sa["id"]}\] rekeyed between [^\n]*\.\.\.{re.escape(sa["peer"])}\[', log.stdout)
               for sa in (after[profile] for profile in changed))


def test_nodes(job):
    from purevpn_apply import read_active_profiles
    from purevpn_probe import probe
    cfg = load_config()
    runs = job['runs']
    reports = {run['profile']: {**idle(), 'state': 'testing', 'services': run['services']} for run in runs}
    total, completed = sum(len(run['hostnames']) for run in runs), 0

    for run in runs:
        profile = run['profile']
        if run['proof'] != fingerprint(profile, cfg):
            raise Reject('分流設定已變更，請再實測。')
        for host in run['hostnames']:
            for target, report in reports.items():
                save_report(target, {**report, 'job_id': job['id'], 'completed': completed, 'total': total,
                                     'current_profile': profile, 'current_hostname': host,
                                     'estimate_seconds': max(total - completed, 0) * (NODE_BUDGET + 15),
                                     'message': f'正在測試 {profile.upper()} · {host}；已完成 {completed}／{total} 個節點。'})
            started = time.time()
            before = read_active_profiles()
            result = probe(host, profile, run['services'], cfg[f'{profile.upper()}_IPSEC_USERNAME'],
                           cfg[f'{profile.upper()}_IPSEC_PASSWORD'], cfg['IPSEC_REMOTE_ID'], budget=NODE_BUDGET)
            if not continuous_ike(before, read_active_profiles(), started):
                raise Reject('實測期間現有 IKEv2 出口變動，已停止，請確認目前出口健康。')
            if profile == 'cn' and result.get('country') != 'CN':
                result['passed'] = False
            result['tested_at'] = time.time()
            reports[profile]['results'].append(result)
            completed += 1
            for target, report in reports.items():
                save_report(target, {**report, 'job_id': job['id'], 'completed': completed, 'total': total,
                                     'current_profile': profile, 'current_hostname': host,
                                     'estimate_seconds': max(total - completed, 0) * (NODE_BUDGET + 15),
                                     'message': f'已完成 {completed}／{total} 個節點；目前處理 {profile.upper()} · {host}。'})
    now = time.time()
    for run in runs:
        report = reports[run['profile']]
        passed = sorted((r for r in report['results'] if r['passed'] and now - r['tested_at'] <= FRESH),
                        key=lambda r: (-len(r['successes']) / max(len(r['attempts']), 1), r['latency_ms'], r['hostname']))
        message = '已完成實測。' if passed else ('合格結果已過期，請重測欲套用的節點。' if any(r['passed'] for r in report['results'])
                                           else '沒有合格節點，保留目前設定。')
        save_report(run['profile'], {**report, 'job_id': job['id'], 'state': 'ready', 'completed': completed, 'total': total,
                                         'tested_at': now, 'proof': run['proof'], 'message': message,
                                         'recommended': passed[0]['hostname'] if passed else None})


def work(job):
    profile = job['profile']
    try:
        if job['action'] == 'test':
            test_nodes(job)
            return
        else:
            from purevpn_apply import apply
            result = apply(job)
    except Reject as error:
        result = {**idle(), 'state': 'failed', 'message': str(error)}
    except Exception as error:
        print(f'PureVPN job failed: {type(error).__name__}', file=sys.stderr)
        result = {**idle(), 'state': 'failed', 'message': '工作無法驗證，請查看主機服務紀錄。'}
    for target in [run['profile'] for run in job.get('runs', [])] or [profile]:
        if job['action'] == 'test':
            previous = status(target, public=False)
            value = {**previous, **{key: result[key] for key in ('state', 'message')}, 'recommended': None}
        else:
            value = result
            save_report(target, {**value, 'job_id': job['id']})


def main():
    os.umask(0o077)
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    command = sys.argv[1]
    if command in ('work', 'recover'):
        sys.modules.setdefault('purevpn_select', sys.modules[__name__])
        job = read_json(ROOT / 'job.json', REPORT_LIMIT)
        if sys.argv[2] != job.get('id'):
            return
        if command == 'work':
            work(job)
        else:
            if (ROOT / 'recovery').is_dir():
                from purevpn_apply import recover
                save_report(job['profile'], {**recover(job), 'job_id': job['id']})
            else:
                for target in [run['profile'] for run in job.get('runs', [])] or [job['profile']]:
                    report = status(target, public=False)
                    if report['state'] in ('testing', 'applying'):
                        save(state_path(target), {**report, 'state': 'failed', 'recommended': None, 'message': '背景工作中斷。'})
        return
    try:
        if command == 'catalog':
            response = catalog()
        elif command == 'status':
            response = status(sys.argv[2], job_id=sys.argv[3] if len(sys.argv) > 3 else None)
        elif command in ('test', 'apply'):
            response = admit(command, json.loads(sys.stdin.buffer.read(8193)))
        else:
            raise Reject('不支援的請求。')
        print(json.dumps({'ok': True, 'value': response}, ensure_ascii=False))
    except Reject as error:
        print(json.dumps({'ok': False, 'error': str(error)}, ensure_ascii=False))
    except (OSError, AttributeError, ValueError, subprocess.SubprocessError):
        print(json.dumps({'ok': False, 'error': '節點資料或管理服務暫時不可用。'}, ensure_ascii=False))


if __name__ == '__main__':
    main()
