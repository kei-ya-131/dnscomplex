#!/usr/bin/env python3
"""Apply an already-qualified endpoint through the gateway's existing dual-slot handover."""
import contextlib
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
from urllib.parse import urlsplit

from purevpn_select import CONFIG, HOST, ROOT, Reject, atomic, fingerprint, load_config, read_bytes, read_json, save, sync_dir

MANAGER = '/usr/local/sbin/dnscomplex'
SWAN = Path('/etc/swanctl/swanctl.conf')
JOURNAL = ROOT / 'recovery'
LOCK = '/run/lock/dnscomplex-maintenance.lock'
NAMES = {'ai', 'cn', 'ai-next', 'cn-next'}
LIST_KEYS = {'local_addrs', 'remote_addrs', 'proposals', 'esp_proposals', 'ah_proposals',
             'local_ts', 'remote_ts', 'vips', 'pools', 'groups', 'cert_policy'}
TLS = ssl.create_default_context()


def command(args, timeout=8):
    return subprocess.run(args, capture_output=True, text=True, check=True, timeout=timeout).stdout


def manager(statement, *args, timeout=20):
    # The installed gateway owns runtime route, gate and overlap logic. Only fixed
    # shell statements are used; every input is passed as a positional argument.
    return command(['/bin/bash', '-c', 'source "$1"; shift; load_config; ' + statement,
                    'purevpn', MANAGER, *map(str, args)], timeout)


def known_address(value):
    parsed = ipaddress.IPv4Address(value)
    if parsed.is_unspecified or parsed.is_loopback or parsed.is_multicast:
        raise ValueError('invalid probe IPv4')
    return str(parsed)


def all_sas():
    raw = command(['swanctl', '--list-sas'], 6)
    result = {}
    sections = re.split(r'(?m)(?=^[^\s].*?: #\d+,)', raw)
    for section in sections:
        match = re.match(r'^(ai(?:-next)?|cn(?:-next)?): #(\d+), ESTABLISHED, IKEv2.*$', section, re.M)
        if not match or not re.search(r'(?mi)^\s+\S+: #\d+,[^\n]*\bINSTALLED\b', section):
            continue
        local = re.search(r'(?m)^\s+local [^\n]+$', section)
        peer = re.search(r'(?m)^\s+remote .* @ ([\d.]+)', section)
        vip = re.findall(r'\[((?:\d{1,3}\.){3}\d{1,3})\]', local[0] if local else '')
        if not peer or len(vip) != 1 or match[1] in result:
            raise Reject('無法唯一識別現有 IKEv2 隧道。')
        result[match[1]] = {'name': match[1], 'id': int(match[2]), 'vip': known_address(vip[0]),
                            'peer': known_address(peer[1]), 'header': match[0]}
    return result


def route(profile):
    table = manager('ipsec_profile_route_table "$1"', profile).strip()
    rows = json.loads(command(['ip', '-j', '-4', 'route', 'show', 'table', table, 'default']))
    rows = [row for row in rows if row.get('dev') == 'ipsec-' + profile]
    if len(rows) != 1:
        raise Reject('現有分流路由沒有唯一的來源地址。')
    return table, known_address(rows[0].get('prefsrc'))


def read_active_profiles():
    sas = all_sas()
    active = {}
    for profile in ('ai', 'cn'):
        _, vip = route(profile)
        matches = [sa for name, sa in sas.items() if name.removesuffix('-next') == profile and sa['vip'] == vip]
        if len(matches) != 1:
            raise Reject('現有分流的活動隧道無法確認。')
        active[profile] = matches[0]
    return active


def split_blocks(text):
    return {m[1]: m for m in re.finditer(r'(?ms)^  (ai(?:-next)?|cn(?:-next)?) \{\n(.*?)^  \}', text)}


def transform(text, name, old, new, staged=False, quiet_start=False):
    matches = list(re.finditer(rf'(?ms)^  {re.escape(name)} \{{\n(.*?)^  \}}', text))
    if len(matches) != 1:
        raise Reject('雙槽 IKEv2 設定格式不符合已驗證配置。')
    match = matches[0]
    block, count = re.subn(r'(?m)^(    remote_addrs = )[^\r\n]+$',
                           lambda m: m[1] + new if m[0] == m[1] + old else m[0], match[0])
    if count != 1 or f'    remote_addrs = {new}\n' not in block:
        raise Reject('正式 IKEv2 主機設定已變更。')
    if staged or quiet_start:
        block, count = re.subn(r'(?m)^(        start_action = )[^\r\n]+', r'\g<1>none', block)
        if count != 1:
            raise Reject('找不到雙槽的啟動規則。')
    if staged:
        block = re.sub(r'(?m)^    unique = [^\r\n]+\n', '', block)
        block = block.replace('    version = 2\n', '    version = 2\n    unique = never\n')
        block = re.sub(r'(?m)^(        close_action = )[^\r\n]+', r'\g<1>none', block)
        block = re.sub(r'(?m)^(        dpd_action = )[^\r\n]+', r'\g<1>clear', block)
    return text[:match.start()] + block + text[match.end():]


def load_payload(text, name):
    matches = split_blocks(text)
    if set(matches) != NAMES:
        raise Reject('此選擇器需要已驗證的 AI/CN 雙槽設定。')
    stack = [{}]
    for raw in matches[name][2].splitlines():
        line = raw.strip()
        if not line:
            continue
        if line == '}':
            if len(stack) < 2:
                raise ValueError('invalid connection nesting')
            stack.pop()
        elif (section := re.fullmatch(r'([a-zA-Z0-9_-]+) \{', line)):
            child = {}
            if section[1] in stack[-1]:
                raise ValueError('duplicate connection section')
            stack[-1][section[1]] = child
            stack.append(child)
        elif (item := re.fullmatch(r'([a-zA-Z0-9_-]+) = (.+)', line)):
            key, value = item.groups()
            if key in stack[-1]:
                raise ValueError('duplicate connection key')
            if value.startswith('"'):
                value, = shlex.split(value)
            stack[-1][key] = [x.strip() for x in value.split(',')] if key in LIST_KEYS else value
        else:
            raise ValueError('unsupported connection syntax')
    if len(stack) != 1 or set(stack[0].get('children', ())) != {name}:
        raise ValueError('invalid child connection')
    return {name: stack[0]}


def vici_fields(values):
    def name(key):
        key = key.encode()
        return bytes([len(key)]) + key

    def blob(value):
        value = value.encode()
        return struct.pack('!H', len(value)) + value

    for key, value in values.items():
        if isinstance(value, dict):
            yield b'\x01' + name(key)
            yield from vici_fields(value)
            yield b'\x02'
        elif isinstance(value, list):
            yield b'\x04' + name(key)
            yield from (b'\x05' + blob(entry) for entry in value)
            yield b'\x06'
        else:
            yield b'\x03' + name(key) + blob(value)


def load_conn(text, name, socket_path='/run/charon.vici'):
    request = b'\x00\x09load-conn' + b''.join(vici_fields(load_payload(text, name)))
    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(8)
        control.connect(str(socket_path))
        control.sendall(struct.pack('!I', len(request)) + request)
        with control.makefile('rb') as response:
            size, = struct.unpack('!I', response.read(4))
            if not 1 <= size <= 65536:
                raise ValueError('invalid VICI response size')
            payload = response.read(size)
    if len(payload) != size or not payload.startswith(b'\x01\x03\x07success\x00\x03yes'):
        raise Reject('strongSwan 拒絕這條候選連線。')


def clear_rule(comment):
    data = json.loads(command(['nft', '-j', '-a', 'list', 'chain', 'inet', 'dnscomplex', 'output']))
    for entry in data['nftables']:
        rule = entry.get('rule', {})
        if rule.get('comment') == comment:
            command(['nft', 'delete', 'rule', 'inet', 'dnscomplex', 'output', 'handle', str(int(rule['handle']))])


def live_fetch(profile, vip, url, comment):
    started = time.monotonic()
    target = urlsplit(url)
    if (target.scheme, target.port, target.username) != ('https', None, None) or target.hostname not in {
            'www.cloudflare.com', 'api.openai.com', 'chatgpt.com', 'claude.ai', 'api.anthropic.com'}:
        raise ValueError('invalid probe URL')
    addresses = command(['getent', 'ahostsv4', target.hostname], 4)
    ip = next((row.split()[0] for row in addresses.splitlines()
               if row.split() and ipaddress.IPv4Address(row.split()[0]).is_global), None)
    if not ip:
        raise ValueError('hostname has no public IPv4')
    mark, route_mark = map(int, manager('if [[ "$1" == ai ]]; then printf "%d %d" "$IPSEC_DATAPLANE_AI_MARK" "$AI_MARK"; else printf "%d %d" "$IPSEC_DATAPLANE_CN_MARK" "$CN_MARK"; fi', profile).split())
    device = 'ipsec-' + profile
    command(['nft', 'insert', 'rule', 'inet', 'dnscomplex', 'output', 'ip', 'saddr', vip, 'oifname', device,
             'ip', 'daddr', ip, 'tcp', 'dport', '443', 'meta', 'mark', str(mark), 'meta', 'mark', 'set',
             str(route_mark), 'accept', 'comment', '"' + comment + '"'])
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(5)
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b'\x00')
            raw.bind((vip, 0))
            raw.connect((ip, 443))
            with TLS.wrap_socket(raw, server_hostname=target.hostname) as tls:
                uri = target.path or '/'
                tls.sendall(f'GET {uri} HTTP/1.1\r\nHost: {target.hostname}\r\nAccept: */*\r\nanthropic-version: 2023-06-01\r\nUser-Agent: dnscomplex\r\nConnection: close\r\n\r\n'.encode())
                answer = http.client.HTTPResponse(tls)
                answer.begin()
                return {'status': answer.status, 'final_url': url, 'body': answer.read(262144),
                        'latency_ms': (time.monotonic() - started) * 1000}
    finally:
        clear_rule(comment)


def available_slots():
    loaded = command(['swanctl', '--list-conns'])
    names = set(re.findall(r'(?m)^([\w-]+):', loaded))
    if names != NAMES:
        raise Reject('此主機未載入所需的四個 IKEv2 連線槽。')


@contextlib.contextmanager
def maintenance():
    with open(LOCK, 'a+b') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Reject('閘道正在執行其他維護工作，請稍後重試。') from None
        command(['/usr/bin/python3', '/usr/local/libexec/dnscomplex-operation', 'gate'])
        yield


def prepare(job, old):
    profile = job['profile']
    original_swan = read_bytes(SWAN)
    original_config = read_bytes(CONFIG)
    old_host = load_config().get(f'{profile.upper()}_IPSEC_SERVER', '')
    hostname = job['hostname']
    standby = profile + '-next' if old['name'] == profile else profile
    staged = original_swan.decode()
    persisted = staged
    for name in (profile, profile + '-next'):
        persisted = transform(persisted, name, old_host, hostname)
        staged = transform(staged, name, old_host, hostname, staged=True)
    key = profile.upper() + '_IPSEC_SERVER'
    config, count = re.subn(rb'(?m)^' + key.encode() + rb'=.*$', key.encode() + b"='" + hostname.encode() + b"'", original_config)
    if count != 1:
        raise Reject('找不到唯一的原有伺服器設定。')
    return standby, original_swan, original_config, persisted.encode(), staged, config


def rollback(job):
    profile = job['profile']
    state = read_json(JOURNAL / 'state.json')
    old = state['old']
    standby = state['standby']
    comment = state['comment']
    clear_rule(comment)
    original_swan = read_bytes(JOURNAL / 'swan.old')
    original_config = read_bytes(JOURNAL / 'config.old')
    if read_bytes(SWAN) not in (original_swan, read_bytes(JOURNAL / 'swan.new')) or read_bytes(CONFIG) not in (original_config, read_bytes(JOURNAL / 'config.new')):
        raise Reject('正式設定其後已變更，需人工核對回復。')
    atomic(SWAN, original_swan)
    atomic(CONFIG, original_config)
    current = all_sas()
    if current.get(old['name']) != old:
        raise Reject('原有 IKEv2 隧道身份已變更，需人工核對回復。')
    active = read_active_profiles()[profile]
    if active != old:
        manager('watchdog_budget_start && sas=$(swanctl --list-sas) && ipsec_dynamic_reconcile_overlap "$1" "$2" "$sas" "$3"',
                profile, active['vip'], old['vip'], timeout=38)
    if read_active_profiles()[profile] != old:
        raise Reject('舊出口未通過回復驗證。')
    candidate = all_sas().get(standby)
    if candidate:
        if candidate != state.get('candidate'):
            raise Reject('候選 IKEv2 隧道身份未能核實，需人工核對回復。')
        if not (Path('/run/dnscomplex') / f'ipsec-{profile}-drain').exists():
            command(['swanctl', '--terminate', '--ike-id', str(candidate['id']), '--timeout', '5'], 8)
    # The original on-disk profile retains its boot-time start behavior. In
    # memory, the unused/draining slot must stay passive. Immediately loading
    # the canonical primary with start_action=start can start a second SA for
    # the still-active old VIP, even after routes were successfully restored.
    old_host = load_config()[profile.upper() + '_IPSEC_SERVER']
    baseline = original_swan.decode()
    load_conn(transform(baseline, standby, old_host, old_host, staged=True), standby)
    if state.get('old_slot_staged'):
        load_conn(transform(baseline, old['name'], old_host, old_host, quiet_start=True), old['name'])
    if read_active_profiles()[profile] != old:
        raise Reject('重載原連線後，舊出口未通過回復驗證。')
    manager('profile_egress_gate_is_open "$1"', profile)
    finish_journal()


def finish_journal():
    committed = ROOT / 'recovery-finished'
    if committed.exists():
        shutil.rmtree(committed)
    os.rename(JOURNAL, committed)
    sync_dir(ROOT)
    shutil.rmtree(committed)
    sync_dir(ROOT)


def recover(job):
    from purevpn_select import idle
    try:
        with maintenance():
            rollback(job)
        return {**job.get('evidence', idle()), 'state': 'rolled-back', 'message': '套用失敗，已還原原有出口。'}
    except Exception as error:
        print(f'PureVPN recovery is pending: {type(error).__name__}', file=sys.stderr)
        return {**job.get('evidence', idle()), 'state': 'recovery-required', 'recommended': None,
                'message': '回復需要人工核對，已保留回復資料。'}


def apply(job):
    from purevpn_probe import verify_services
    profile = job['profile']
    comment = 'dnscomplex-purevpn-live-' + job['id']
    evidence = job['evidence']
    with maintenance():
        cfg = load_config()
        if cfg.get(f'{profile.upper()}_EGRESS_MODE', 'ipsec') != 'ipsec' or fingerprint(profile, cfg) != job['proof']:
            raise Reject('分流設定已變更，請再實測。')
        if not 0 <= time.time() - evidence['tested_at'] <= 600:
            raise Reject('實測資料已過期。')
        available_slots()
        manager('ipsec_dynamic_bind "$1" && profile_egress_gate_is_open "$1" && ipsec_dynamic_drain_read "$1" && [[ -z "$IPSEC_DRAIN_NEXT" ]]', profile)
        before = read_active_profiles()
        old = before[profile]
        other = 'cn' if profile == 'ai' else 'ai'
        if job['hostname'] == cfg[profile.upper() + '_IPSEC_SERVER']:
            check = verify_services(lambda url: live_fetch(profile, old['vip'], url, comment), profile, job['services'])
            if not check.get('passed') or read_active_profiles() != before:
                raise Reject('目前節點的即時出口未通過複驗。')
            return {**evidence, 'state': 'applied', 'message': '目前已使用同一節點，即時出口複驗通過。'}
        standby, original_swan, original_config, new_swan, staged, new_config = prepare(job, old)
        if standby in all_sas():
            raise Reject('備用 IKEv2 槽仍有工作階段，請等候排空後重試。')
        pending = ROOT / 'recovery-preparing'
        pending.mkdir(mode=0o700)
        recovery = {'old': old, 'standby': standby, 'comment': comment, 'old_slot_staged': False}
        save(pending / 'state.json', recovery)
        for name, content in (('swan.old', original_swan), ('config.old', original_config), ('swan.new', new_swan), ('config.new', new_config)):
            atomic(pending / name, content)
        os.rename(pending, JOURNAL)
        sync_dir(ROOT)
        try:
            # Only the standby definition changes before proving the live candidate.
            load_conn(staged, standby)
            try:
                command(['swanctl', '--initiate', '--ike', standby, '--child', standby, '--timeout', '18'], 22)
            finally:
                candidate = all_sas().get(standby)
                if candidate:
                    recovery['candidate'] = candidate
                    save(JOURNAL / 'state.json', recovery)
            if not candidate or candidate['vip'] in {item['vip'] for item in before.values()} or read_active_profiles() != before:
                raise Reject('候選隧道未通過隔離或身分檢查。')
            check = verify_services(lambda url: live_fetch(profile, candidate['vip'], url, comment), profile, job['services'])
            if not check.get('passed') or read_active_profiles() != before or all_sas().get(standby) != candidate:
                raise Reject('候選的正式 IKEv2 出口複驗失敗。')
            manager('watchdog_budget_start && sas=$(swanctl --list-sas) && ipsec_dynamic_reconcile_overlap "$1" "$2" "$sas"',
                    profile, old['vip'], timeout=38)
            now = read_active_profiles()
            if now.get(profile) != candidate or now.get(other) != before[other]:
                raise Reject('正式路由驗收失敗。')
            manager('profile_egress_gate_is_open "$1" && profile_egress_gate_is_open "$2"', profile, other)
            # Keep the draining SA on its original connection object, but make
            # any subsequent use of its slot resolve to the newly selected peer.
            recovery['old_slot_staged'] = True
            save(JOURNAL / 'state.json', recovery)
            load_conn(staged, old['name'])
            if read_active_profiles() != now:
                raise Reject('變更舊槽定義後活動隧道身分變動。')
            atomic(SWAN, new_swan)
            atomic(CONFIG, new_config)
            if load_config().get(profile.upper() + '_IPSEC_SERVER') != job['hostname']:
                raise Reject('套用後的實際設定與候選不符。')
            finish_journal()
            return {**evidence, 'state': 'applied', 'message': '已套用選中分流，實際出口複驗通過。'}
        except Exception as error:
            print(f'PureVPN apply stopped: {type(error).__name__}', file=sys.stderr)
            try:
                rollback(job)
            except Exception as recovery_error:
                print(f'PureVPN rollback stopped: {type(recovery_error).__name__}', file=sys.stderr)
                return {**evidence, 'state': 'recovery-required', 'recommended': None, 'message': '回復需要人工核對，已保留回復資料。'}
            return {**evidence, 'state': 'rolled-back', 'message': '套用未通過，已還原原有出口。'}
