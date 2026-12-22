"""Private picker integration for the existing authenticated management page."""
import json
from pathlib import Path
import re
import subprocess
import socket
from urllib.parse import parse_qs, urlsplit

DIRECTORY = Path('/opt/dnscomplex-purevpn-selector')
LOGIN = Path('/etc/dnscomplex/purevpn-login-url')


def render(page, host=''):
    try:
        fragment = (DIRECTORY / 'purevpn_selector.html').read_text(encoding='utf-8')
        with LOGIN.open(encoding='ascii') as config:
            url = config.read(256).strip()
    except (OSError, UnicodeError):
        return page
    login = ''
    if re.fullmatch(r'https://(?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+:8443/', url):
        if host == urlsplit(url).netloc:
            login = ('<details id="purevpnLogin" class="purevpn-login">'
                     '<summary>PureVPN 登入與清單管理</summary>'
                     '<iframe id="purevpnLoginFrame" data-src="/purevpn/" referrerpolicy="no-referrer" '
                     'title="PureVPN 登入與清單管理"></iframe></details>')
        else:
            login = (f'<p class="purevpn-login"><a href="{url}#split" class="purevpn-login-button">'
                     '開啟 HTTPS 管理頁登入 PureVPN</a></p>')
    regions = DIRECTORY / 'regions.html'
    if regions.is_file():
        fragment = regions.read_text() + fragment
        page = page.replace('>AI/CN 分流</button>', '>分流管理</button>')
    return page.replace('<!-- PUREVPN_SELECTOR -->', fragment.replace('<!-- PUREVPN_LOGIN -->', login))


def dispatch(handler):
    target = urlsplit(handler.path)
    route = target.path.removeprefix('/api/purevpn/')
    if route == 'regions' and not target.query:
        return region_api(handler)
    args = []
    data = None
    if handler.command == 'POST' and route in ('test', 'apply') and not target.query:
        expected_host = handler.headers.get('Host', '')
        if (not re.fullmatch(r'(?:[\w.-]+|\[[\da-fA-F:]+\])(?::\d{1,5})?', expected_host) or
                handler.headers.get_all('Origin') not in ([f'http://{expected_host}'], [f'https://{expected_host}']) or
                handler.headers.get_all('X-Dnscomplex-PureVPN') != ['1'] or
                handler.headers.get('Content-Type', '').split(';', 1)[0] != 'application/json'):
            handler.send_json({'message': '操作必須由目前的管理頁發起。'}, 403)
            return
        data = json.dumps(handler.json_object(handler.read_body(8192)), ensure_ascii=False)
    elif handler.command == 'GET' and route == 'status':
        query = parse_qs(target.query, max_num_fields=2)
        profiles = query.get('profile', [])
        if profiles not in (['ai'], ['cn']):
            handler.send_json({'message': '請選擇 AI 或 CN。'}, 400)
            return
        args = profiles
        jobs = query.get('job_id', [])
        if jobs:
            if len(jobs) != 1 or not re.fullmatch(r'[0-9a-f]{32}', jobs[0]):
                handler.send_json({'message': '背景工作編號不正確。'}, 400)
                return
            args.append(jobs[0])
    elif not (handler.command == 'GET' and route == 'catalog' and not target.query):
        handler.send_json({'message': '找不到此資源。'}, 404)
        return
    try:
        run = subprocess.run(['/usr/bin/python3', str(DIRECTORY / 'purevpn_select.py'), route, *args],
                             input=data, text=True, capture_output=True, timeout=15, check=True)
        result = json.loads(run.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        handler.send_json({'message': '節點資料或管理服務暫時不可用。'}, 503)
        return
    if result.get('ok') is True:
        handler.send_json(result['value'], 202 if handler.command == 'POST' else 200)
    else:
        handler.send_json({'message': result.get('error', '無法處理節點操作。')}, 409)

def region_api(handler):
    # The host handler already authenticates and enforces manage_settings.
    origin = getattr(handler, 'management_origin', '')
    if not origin.startswith('https://'):
        handler.send_json({'message':'請使用 HTTPS 管理頁'},403)
        return
    req={'action':'state'}
    if handler.command=='POST':
        if (handler.headers.get_all('Origin')!=[origin] or
                handler.headers.get_all('X-Dnscomplex-PureVPN')!=['1'] or
                handler.headers.get_content_type()!='application/json'):
            handler.send_json({'message':'請由管理頁操作'},403)
            return
        req=handler.json_object(handler.read_body(49152))
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(15)
            sock.connect('/run/dnscomplex-regions/control')
            sock.sendall(json.dumps(req,ensure_ascii=False).encode()+b'\n')
            with sock.makefile('rb') as stream:
                result=json.loads(stream.readline(4194304))
        handler.send_json(result,409 if 'error' in result else 200,{'Cache-Control':'no-store'})
    except (ValueError,OSError):
        handler.send_json({'message':'分流服務暫時未能回應，請刷新確認狀態'},503)
