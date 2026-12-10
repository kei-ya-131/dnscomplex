#!/usr/bin/env python3
"""Management transport contracts on emitted source and loopback-only HTTP."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from web_operation_contract_test import web_module


ROOT = Path(__file__).resolve().parents[1]


class WebTransport(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.web = web_module(self.root)
        self.web.parse_config = lambda: {'DNSCOMPLEX_WEB_PASSWORD': 'fixture-password',
                                         'DNSCOMPLEX_WEB_LISTEN': '192.0.2.10', 'DNSCOMPLEX_WEB_PORT': '8088'}

    def test_management_app_starts_on_loopback_and_requires_proxy(self):
        with patch.object(self.web.subprocess, 'run'), patch.object(self.web, 'BoundedHTTPServer') as server:
            self.web.main()
        self.assertEqual(server.call_args.args[0], ('127.0.0.1', 8088))
        self.assertTrue(server.return_value.require_https_proxy)

    def test_verified_https_login_issues_secure_cookie_and_direct_http_has_no_login(self):
        server = self.web.BoundedHTTPServer(('127.0.0.1', 0), self.web.Handler)
        server.require_https_proxy = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), thread.join(2), server.server_close()))

        def request(method, path, headers=None, body=None):
            client = HTTPConnection('127.0.0.1', server.server_port, timeout=3)
            try:
                client.request(method, path, body=body, headers=headers or {})
                result = client.getresponse()
                return result.status, result.getheader('Set-Cookie'), result.read()
            finally:
                client.close()

        self.assertEqual(request('GET', '/login')[0], 426)
        proxy = {'Host': '192.0.2.10:8443', 'X-Forwarded-Proto': 'https'}
        self.assertEqual(request('GET', '/login', proxy)[0], 200)
        password = b'username=admin&password=fixture-password'
        self.assertEqual(request('POST', '/login', proxy, password)[0], 403)
        self.assertEqual(request('POST', '/login', dict(proxy, Origin='null'), password)[0], 403)
        accepted = request('POST', '/login', dict(proxy, Origin='https://192.0.2.10:8443'), password)
        self.assertEqual(accepted[0], 303)
        self.assertIn('Secure; HttpOnly; SameSite=Strict', accepted[1])

    def test_same_origin_https_adguard_login_reaches_upstream(self):
        requests = []

        class AdGuard(BaseHTTPRequestHandler):
            def do_POST(self):
                requests.append((self.path, self.rfile.read(int(self.headers['Content-Length']))))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args):
                pass

        upstream = HTTPServer(('127.0.0.1', 0), AdGuard)
        server = self.web.BoundedHTTPServer(('127.0.0.1', 0), self.web.Handler)
        server.require_https_proxy = True
        for instance in (upstream, server):
            thread = threading.Thread(target=instance.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(instance.server_close)
            self.addCleanup(thread.join, 2)
            self.addCleanup(instance.shutdown)

        def request(origin):
            connection = HTTPConnection('127.0.0.1', server.server_port, timeout=3)
            try:
                connection.request('POST', '/adguard/control/login', b'{}', {
                    'Host': '192.0.2.10:8443', 'X-Forwarded-Proto': 'https', 'Origin': origin})
                return connection.getresponse().status
            finally:
                connection.close()

        with patch.object(self.web.Handler, 'authed', return_value=True), \
             patch.object(self.web, 'ADGUARD_UPSTREAM', upstream.server_address):
            self.assertEqual(request('http://192.0.2.10:8443'), 403)
            self.assertEqual(request('https://192.0.2.10:8443'), 204)
        self.assertEqual(requests, [('/control/login', b'{}')])

    def test_installer_emits_scoped_caddy_proxy_and_credential_free_redirect(self):
        config = self.root / 'config.env'
        config.write_text((ROOT / 'examples/routeros-policy.config.env').read_text().replace('CHANGE_ME_', 'fixture-'))
        emitted = self.root / 'emitted'
        result = subprocess.run(['bash', str(ROOT / 'install.sh'), '--dry-run', '--config', str(config)],
                                env=dict(os.environ, DNSCOMPLEX_ROOT=str(emitted)),
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        caddy = emitted / 'etc/dnscomplex/management.Caddyfile'
        self.assertTrue(caddy.is_file(), 'HTTPS must be rendered by the normal installer')
        content = caddy.read_text()
        for directive in ('tls internal', 'reverse_proxy 127.0.0.1:8088', 'method GET HEAD', '426', 'remote_ip'):
            self.assertIn(directive, content)
        self.assertIn('Referrer-Policy "same-origin"', content)
        self.assertNotIn('Referrer-Policy "no-referrer"', content)
        unit = (emitted / 'etc/systemd/system/dnscomplex-web-https.service').read_text()
        self.assertIn('Environment=HOME=/var/lib/dnscomplex-web-tls', unit)
        relay = (emitted / 'usr/local/share/dnscomplex/purevpn/relay.Caddyfile').read_text()
        self.assertIn('@purevpn_paths path /purevpn /purevpn/*', relay)
        self.assertIn('header @purevpn_paths Referrer-Policy "no-referrer"', relay)
        self.assertEqual(relay.count('Referrer-Policy "no-referrer"'), 1)
        self.assertIn('reverse_proxy {$PUREVPN_WEB_UPSTREAM} {\n\t\t\t\theader_down Referrer-Policy same-origin', relay)
        self.assertIn('@outsideAdGuard not path /adguard /adguard/*', relay)
        self.assertIn('header @outsideAdGuard Content-Security-Policy', relay)
        portal_dir = emitted / 'usr/local/share/dnscomplex/purevpn'
        portal = (portal_dir / 'install-portal.sh').read_text()
        self.assertIn('PUREVPN_WEB_UPSTREAM=127.0.0.1:{web_port}', portal)
        self.assertIn('check(\'/login\', 200)', portal)
        portal_unit = (portal_dir / 'dnscomplex-purevpn-https.service').read_text()
        for directive in ('Wants=network-online.target', 'RestartSec=5s', 'StartLimitIntervalSec=0'):
            self.assertIn(directive, portal_unit)

    def test_preflight_requires_the_private_caddy_unit_only_in_managed_mode(self):
        source = (ROOT / 'install.sh').read_text()
        validation = re.search(r'(?ms)^validate_rendered_install\(\) \{\n.*?^\}', source).group()
        validation = validation.replace('/usr/local/libexec/dnscomplex-web-caddy adapt', 'caddy_adapt')
        validation = validation.replace('/opt/AdGuardHome/AdGuardHome --check-config', 'adguard_check')
        fixture = r'''
DRY_RUN=0
DEPLOY_MODE=routeros-policy
DNSCOMPLEX_WEB_TLS_MODE=$1
log() { :; }
caddy_adapt() { [[ "$DNSCOMPLEX_WEB_TLS_MODE" == managed ]]; }
adguard_check() { :; }
bash() { :; }
python3() { if [[ "$1" == - ]]; then cat >/dev/null; fi; }
validate_rendered_smartdns() { :; }
sing-box() { :; }
xray() { :; }
nft() { :; }
systemd-analyze() { printf '%s\n' "$@"; }
'''
        for mode in ('managed', 'external'):
            with self.subTest(mode=mode):
                result = subprocess.run(['bash', '-ec', fixture + validation + '\nvalidate_rendered_install',
                                         'preflight', mode], text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                units = result.stdout.splitlines()
                self.assertIn('/etc/systemd/system/dnscomplex-web.service', units)
                self.assertEqual('/etc/systemd/system/dnscomplex-web-https.service' in units, mode == 'managed')


if __name__ == '__main__':
    unittest.main()
