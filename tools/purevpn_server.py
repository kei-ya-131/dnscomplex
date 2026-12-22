#!/usr/bin/env python3
"""Private Unix-socket backend for the dnscomplex PureVPN HTTPS companion."""

import hmac
import json
import os
from pathlib import Path
import secrets
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler

APP = Path(__file__).resolve().parent
PORTAL = os.environ.get('PUREVPN_HTTPS_ORIGIN', '')
STATE = Path(os.environ.get('STATE_DIRECTORY', '/var/lib/dnscomplex-purevpn'))
RUN = Path(os.environ.get('RUNTIME_DIRECTORY', '/run/dnscomplex-purevpn'))
PROFILE = STATE / 'browser'
CATALOG = STATE / 'candidates.json'
PANEL = RUN / 'panel.sock'
WEBSOCKET = RUN / 'ws.sock'
LOGIN_LIMIT = 20 * 60
REFRESH_LIMIT = 15 * 60
COOKIE = '__Secure-purevpn-view'

PAGE = '''<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PureVPN 節點</title><style>
body{margin:0;background:#fff;color:#17202a;font:14px system-ui,sans-serif}main{padding:14px}.actions{display:flex;align-items:center;flex-wrap:wrap;gap:8px}button{font:inherit;padding:8px 11px;border-radius:6px;cursor:pointer;border:1px solid #d7dde6;background:#fff;color:#17202a}button.primary{background:#0b5cad;color:#fff;border-color:#0b5cad}a{color:#0b5cad}p{margin:0 0 10px;color:#687385;line-height:1.5}#state{margin:10px 0 0}iframe{display:block;width:100%;height:clamp(350px,58vw,620px);margin-top:12px;border:0;border-radius:6px;background:#132335}[hidden]{display:none!important}
</style></head><body><main><p>完成 PureVPN 官方登入和人機驗證後，閘道會自動收集節點。</p><form id="member"><label>PureVPN 會員電郵 <input type="email" autocomplete="username" required></label>
<label>會員密碼 <input type="password" autocomplete="current-password" required></label>
<button>儲存並啟用自動重新登入</button><button type="button" id="erase">移除帳密</button></form>
<p id="memberState"></p><div class="actions"><button class="primary" data-action="login">開啟 PureVPN 登入</button><button data-action="check">檢查登入狀態</button><button data-action="refresh">立即更新清單</button><button data-action="stop">停止操作</button><button data-action="forget">清除登入工作階段</button><a href="candidates.json">下載候選 JSON</a></div><p id="state" role="status"></p><div id="connection" hidden><span id="hint" role="alert"></span> <button id="reconnect">重新連接登入畫面</button></div><iframe id="remote" title="PureVPN 官方登入畫面" hidden></iframe></main><script>
const labels={idle:'尚未執行',login:'正在開啟官方登入，請按畫面完成驗證',collecting:'登入已確認，正在收集節點',check:'正在確認工作階段',checked:'工作階段有效',refresh:'正在收集節點',done:'收集完成',login_required:'PureVPN 要求重新登入',failed:'收集失敗，保留上一份清單',stopped:'操作已停止',forgotten:'已清除登入工作階段',timeout:'操作逾時，保留上一份清單'};
const frame=document.getElementById('remote'); const line=document.getElementById('state'); const connection=document.getElementById('connection'),hint=document.getElementById('hint');
let started=0, serial=0;
function connect(){
 started=Date.now();hint.textContent='正在連接登入畫面…';
 frame.src='novnc/vnc.html?autoconnect=true&resize=scale&path='+encodeURIComponent('/purevpn/websockify');
 frame.hidden=false;
}
document.getElementById('reconnect').onclick=connect;
const member=document.querySelector('#member'), memberState=document.querySelector('#memberState');
async function saveMember(value){
 const res=await fetch('actions/member',{method:'POST',headers:{'X-PureVPN-Action':'1','Content-Type':'application/json'},body:JSON.stringify(value)});
 member.reset();
 if(!res.ok){alert('無法更新，請確認沒有操作進行中及帳密格式正確。');return}
 await read();
}
member.onsubmit=e=>{e.preventDefault();saveMember({email:member.elements[0].value,password:member.elements[1].value})};
document.querySelector('#erase').onclick=()=>{if(confirm('移除帳密及登入狀態？'))saveMember({erase:true})};
async function read(){
 const id=++serial;
 let state;
 try{const res=await fetch('status',{cache:'no-store'});if(!res.ok)throw Error();state=await res.json()}
 catch{if(id===serial)line.textContent='暫時未能讀取登入狀態，稍後會自動重試。';return}
 if(id!==serial)return;
 memberState.textContent=(state.saved?'已啟用定期檢查及自動重新登入':'未儲存會員帳密')+(state.last?' · 上次確認登入 '+new Date(state.last).toLocaleString():'')+(state.required?' · 自動登入已暫停，請開啟登入完成人手驗證':state.failed?' · 未能確認登入，請檢查連線或重新登入':'');
line.textContent=(labels[state.status]||state.status)+(state.collected_at ? ' · '+state.count+' 個候選 · '+new Date(state.collected_at).toLocaleString():'');
connection.hidden=!state.authorized;
if(state.authorized){
 if(frame.hidden)connect();
 const connected=frame.contentDocument?.documentElement.classList.contains('noVNC_connected');
 if(connected)hint.textContent='登入畫面已連接';
 else if(Date.now()-started>8000)hint.textContent='畫面未能連接，請確認瀏覽器信任閘道 HTTPS 憑證後重連。';
}else{
 if(state.viewer)line.textContent='請返回開啟登入的瀏覽器完成驗證。';
 if(!frame.hidden){frame.hidden=true;frame.removeAttribute('src')}
}}
for(const btn of document.querySelectorAll('[data-action]'))btn.onclick=async()=>{const action=btn.dataset.action;if(action==='forget'&&!window.confirm('清除閘道上的 PureVPN 登入工作階段？'))return;
const res=await fetch('actions/'+action,{method:'POST',headers:{'X-PureVPN-Action':'1'}});if(!res.ok){line.textContent=res.status===409?'已有操作進行中。':'無法執行操作。';return;}await read();};
new ResizeObserver(()=>parent.postMessage({purevpnPanelHeight:document.querySelector('main').offsetHeight},location.origin)).observe(document.querySelector('main'));
read();setInterval(read,2000);
</script></body></html>'''


def stop_group(process):
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)


def wait_socket(path, process, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and process.poll() is None:
        if path.is_socket():
            return
        time.sleep(0.1)
    raise RuntimeError('Private browser socket failed to start')


def drain_browser_children():
    # Chromium helpers can start their own process groups. All job children still
    # belong to this single-purpose systemd service with one admitted job at a time.
    relative = Path('/proc/self/cgroup').read_text().split('0::', 1)[1].strip()
    processes = Path('/sys/fs/cgroup') / relative.lstrip('/') / 'cgroup.procs'
    if processes.parent.name != 'dnscomplex-purevpn.service':
        raise RuntimeError('The browser worker is outside its dedicated service')

    def children():
        return {int(value) for value in processes.read_text().split()} - {os.getpid()}

    for sig, grace in ((signal.SIGTERM, 4), (signal.SIGKILL, 4)):
        for pid in children():
            try:
                descriptor = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                if pid in children():
                    signal.pidfd_send_signal(descriptor, sig)
            except ProcessLookupError:
                pass
            finally:
                os.close(descriptor)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline and children():
            time.sleep(0.1)
        if not children():
            return
    raise RuntimeError('Browser subprocesses did not leave the dedicated service')


def collector_command(background, check=False):
    cmd = ['/usr/bin/node', str(APP / 'purevpn_collect.cjs'), '--profile', str(PROFILE)]
    if background:
        cmd = virtual_display(cmd + ['--background'] + (['--check-session'] if check else []))
    return cmd + [str(CATALOG)]


def console():
    # xvfb-run has already created a private Xauthority cookie and selected a free display.
    with tempfile.TemporaryDirectory(prefix='login-', dir=RUN) as directory:
        vnc = Path(directory) / 'vnc.sock'
        processes = []
        try:
            x11 = subprocess.Popen(['/usr/bin/x11vnc', '-display', os.environ['DISPLAY'], '-auth',
                                    os.environ['XAUTHORITY'], '-unixsock', str(vnc), '-rfbport', '0', '-nopw',
                                    '-forever', '-nosel', '-noremote', '-quiet'])
            processes.append(x11)
            wait_socket(vnc, x11)
            ws = subprocess.Popen(['/usr/bin/websockify', '--unix-listen', str(WEBSOCKET),
                                   '--unix-listen-mode', '0660', '--unix-target', str(vnc)],
                                  stderr=subprocess.DEVNULL)
            processes.append(ws)
            wait_socket(WEBSOCKET, ws)
            return subprocess.call(collector_command(False))
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            WEBSOCKET.unlink(missing_ok=True)


def virtual_display(command):
    return ['/usr/bin/xvfb-run', '--auto-servernum', '--server-args=-screen 0 1280x900x24 -nolisten tcp', *command]


class Runner:
    def __init__(self):
        self.lock = threading.RLock()
        self.status = 'idle'
        self.session_before = None
        self.process = None
        self.token = None
        self.deadline = 0
        self.cancelled = False

    def session_stamp(self):
        try:
            return (STATE/'last-session').stat().st_mtime_ns
        except FileNotFoundError:
            return None

    def maintain(self):
        with self.lock:
            if not (STATE/'membership.json').exists() or (STATE/'login-required').exists():
                return False
            stamp = self.session_stamp()
            if stamp and time.time_ns() - stamp < 4 * 3600 * 10**9:
                return False
            return self.start('check')

    def start(self, kind):
        with self.lock:
            if self.process is not None:
                return False
            if kind == 'login':
                WEBSOCKET.unlink(missing_ok=True)
                command = virtual_display([sys.executable, str(Path(__file__).resolve()), '--console'])
            else:
                command = collector_command(True, kind == 'check')
            if kind == 'check' and (STATE/'login-required').exists():
                self.status = 'login_required'
                return True
            self.session_before = self.session_stamp()
            self.cancelled = False
            token = secrets.token_urlsafe(32) if kind == 'login' else None
            limit = LOGIN_LIMIT if kind == 'login' else REFRESH_LIMIT
            if kind == 'check':
                limit = 120
            try:
                job = subprocess.Popen(command, start_new_session=True)
            except OSError:
                self.status = 'failed'
                raise
            self.status, self.token, self.process = kind, token, job
            self.deadline = time.monotonic() + limit
            threading.Thread(target=self.finish, args=(job, limit), daemon=True).start()
            return True

    def finish(self, job, limit):
        try:
            code = job.wait(timeout=limit)
            final = {0: 'done', 3: 'login_required'}.get(code, 'failed')
        except subprocess.TimeoutExpired:
            stop_group(job)
            final = 'timeout'
        with self.lock:
            self.token = None
            WEBSOCKET.unlink(missing_ok=True)
        try:
            drain_browser_children()
        except (OSError, RuntimeError, IndexError):
            # systemd removes the whole cgroup before restarting the listener.
            os._exit(1)
        with self.lock:
            if not self.cancelled:
                if final == 'login_required':
                    (STATE/'login-required').touch(mode=0o600)
                failure = STATE/'session-failed'
                if final == 'done' or self.session_stamp() != self.session_before:
                    failure.unlink(missing_ok=True)
                elif final in ('failed', 'timeout'):
                    failure.touch(mode=0o600)
            if self.status == 'check' and final == 'done':
                final = 'checked'
            self.status = 'stopped' if self.cancelled else final
            self.process = None

    def stop(self):
        with self.lock:
            job = self.process
            self.cancelled = True
            self.token = None
        if job is not None:
            stop_group(job)
        return True

    def forget(self):
        import shutil
        with self.lock:
            if self.process is not None:
                return False
            if PROFILE.exists():
                shutil.rmtree(PROFILE)
            (STATE/'last-session').unlink(missing_ok=True)
            (STATE/'login-required').touch(mode=0o600)
            (STATE/'session-failed').unlink(missing_ok=True)
            self.status = 'forgotten'
            return True

    def membership(self, value):
        with self.lock:
            if self.process is not None:
                return False
            path = STATE / 'membership.json'
            if value == {'erase': True}:
                path.unlink(missing_ok=True)
                return self.forget()
            if not isinstance(value,dict) or set(value) != {'email','password'}:
                return False
            if not all(isinstance(v,str) and v.isprintable() and 0<len(v)<=1024 for v in value.values()) or '@' not in value['email']:
                return False
            with tempfile.NamedTemporaryFile(dir=STATE,delete=False) as f:
                f.write(json.dumps(value,ensure_ascii=False).encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(f.name,path)
            (STATE/'login-required').unlink(missing_ok=True)
            return True

    def valid_viewer(self, token):
        with self.lock:
            return bool(self.token and self.session_stamp() == self.session_before and token.isascii() and time.monotonic() < self.deadline and
                        WEBSOCKET.is_socket() and hmac.compare_digest(token, self.token))

    def snapshot(self):
        with self.lock:
            collecting = self.status == 'login' and self.session_stamp() != self.session_before
            result = {'status': 'collecting' if collecting else self.status,
                      'viewer': bool(not collecting and self.token and WEBSOCKET.is_socket()),
                      'failed': (STATE/'session-failed').exists(),
                      'collected_at': None, 'count': 0}
        try:
            report = json.loads(CATALOG.read_text())
            result['collected_at'] = report['collected_at']
            result['count'] = len(report['candidates'])
        except (OSError, ValueError, KeyError, TypeError):
            pass
        result.update(saved=(STATE/'membership.json').exists(),required=(STATE/'login-required').exists(),
                      last=(STATE/'last-session').read_text()[:40] if (STATE/'last-session').exists() else None)
        return result


class PanelHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, *_):
        pass

    def answer(self, code, body=b'', content='application/json', cookie=None, attachment=False):
        self.send_response(code)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Type', content)
        self.send_header('Content-Length', str(len(body)))
        if cookie:
            self.send_header('Set-Cookie', cookie)
        if attachment:
            self.send_header('Content-Disposition', 'attachment; filename="purevpn-candidates.json"')
        self.end_headers()
        self.wfile.write(body)

    def view_token(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get('Cookie', ''))
            token = cookies[COOKIE].value if COOKIE in cookies else ''
        except CookieError:
            token = ''
        return token

    def do_GET(self):
        runner = self.server.runner
        if self.path == '/view-authorize':
            if self.headers.get_all('Origin') != [PORTAL]:
                self.answer(403)
                return
            self.answer(204 if runner.valid_viewer(self.view_token()) else 403)
        elif self.path == '/':
            self.answer(200, PAGE.encode(), 'text/html; charset=utf-8')
        elif self.path == '/status':
            state = runner.snapshot()
            state['authorized'] = state['viewer'] and runner.valid_viewer(self.view_token())
            self.answer(200, json.dumps(state).encode())
        elif self.path == '/candidates.json':
            try:
                body = CATALOG.read_bytes()
            except FileNotFoundError:
                self.answer(404)
                return
            self.answer(200, body, attachment=True)
        else:
            self.answer(404)

    def do_POST(self):
        if (self.headers.get_all('Origin') != [PORTAL] or self.headers.get_all('X-PureVPN-Action') != ['1'] or
                self.headers.get('Transfer-Encoding') or
                (self.path != '/actions/member' and self.headers.get_all('Content-Length', ['0']) != ['0'])):
            self.answer(403)
            return
        runner = self.server.runner
        try:
            if self.path == '/actions/member':
                try:
                    length, = self.headers.get_all('Content-Length', [])
                    if self.headers.get_content_type() != 'application/json' or not 1 <= int(length) <= 4096:
                        raise ValueError
                    data = json.loads(self.rfile.read(int(length)))
                except (ValueError, RecursionError):
                    self.answer(400)
                    return
                self.answer(204 if runner.membership(data) else 409)
            elif self.path in ('/actions/login', '/actions/refresh', '/actions/check'):
                kind = self.path.rsplit('/', 1)[1]
                if not runner.start(kind):
                    self.answer(409)
                    return
                cookie = f'{COOKIE}={runner.token}; Path=/purevpn/; Max-Age={LOGIN_LIMIT}; Secure; HttpOnly; SameSite=Strict' if kind == 'login' else None
                self.answer(202, cookie=cookie)
            elif self.path == '/actions/stop':
                runner.stop()
                self.answer(202)
            elif self.path == '/actions/forget':
                self.answer(202 if runner.forget() else 409)
            else:
                self.answer(404)
        except OSError:
            self.answer(500)


class PanelServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


if __name__ == '__main__':
    if sys.argv[1:] == ['--console']:
        sys.exit(console())
    if not PORTAL.startswith('https://'):
        sys.exit('PUREVPN_HTTPS_ORIGIN must be configured before starting the portal')
    PANEL.unlink(missing_ok=True)
    WEBSOCKET.unlink(missing_ok=True)
    with PanelServer(str(PANEL), PanelHandler) as server:
        PANEL.chmod(0o660)
        server.runner = Runner()
        due = threading.Event()
        signal.signal(signal.SIGUSR1, lambda *_: due.set())

        def scheduled():
            while True:
                due.wait()
                due.clear()
                try:
                    while not server.runner.start('refresh'):
                        time.sleep(5)
                except OSError:
                    pass

        def maintenance():
            # A short check shares the runner and profile with the daily collection.
            while True:
                try:
                    server.runner.maintain()
                except OSError:
                    (STATE/'session-failed').touch(mode=0o600)
                time.sleep(3600)

        threading.Thread(target=maintenance, daemon=True).start()
        threading.Thread(target=scheduled, daemon=True).start()
        server.serve_forever()
