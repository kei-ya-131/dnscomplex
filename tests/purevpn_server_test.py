import http.client
import importlib.util
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / 'tools' / 'purevpn_server.py'
SPEC = importlib.util.spec_from_file_location('purevpn_server', SCRIPT)
panel = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(panel)
panel.PORTAL = "https://192.0.2.40:8443"


class PortalServiceUnit(unittest.TestCase):
    def test_caddy_home_is_explicit_for_dynamic_service_user(self):
        unit = SCRIPT.parent / 'purevpn-deploy/dnscomplex-purevpn-https.service'
        lines = unit.read_text().splitlines()
        self.assertIn('DynamicUser=yes', lines)
        state = next(line.partition('=')[2] for line in lines
                     if line.startswith('StateDirectory='))
        self.assertIn(f'Environment=HOME=/var/lib/{state}', lines)

    def test_portal_preflights_xvfb_authentication_dependency(self):
        installer = SCRIPT.parent / 'purevpn-deploy/install-portal.sh'
        preflight = next(line for line in installer.read_text().splitlines()
                         if line.startswith('for dependency in '))
        self.assertIn('xauth', preflight.split())




class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, endpoint):
        super().__init__('localhost', timeout=3)
        self.endpoint = endpoint

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.endpoint))


class PanelBoundary(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.endpoint = Path(self.folder.name) / 'panel.sock'
        self.server = panel.PanelServer(str(self.endpoint), panel.PanelHandler)
        self.server.runner = Mock()
        self.server.runner.start.return_value = True
        self.server.runner.token = 'only-in-verified-cookie'
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.addCleanup(self.close_server)

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method, path, headers=None):
        connection = UnixHTTP(self.endpoint)
        try:
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            response.read()
            return response.status, response.getheader('Set-Cookie')
        finally:
            connection.close()

    def test_session_checks_and_verification_latch(self):
        root = Path(self.folder.name)
        with patch.object(panel, 'STATE', root), patch.object(panel, 'CATALOG', root/'nodes.json'), patch.object(panel, 'WEBSOCKET', root/'ws'), patch.object(panel, 'drain_browser_children'):
            r = panel.Runner()
            with patch.object(r, 'start', return_value=True) as start:
                self.assertFalse(r.maintain())
                (root/'membership.json').touch()
                self.assertTrue(r.maintain())
                start.assert_called_once_with('check')
                (root/'last-session').write_text('now')
                self.assertFalse(r.maintain())
                (root/'last-session').unlink()
                job = Mock()
                job.wait.return_value = 3
                r.finish(job, 120)
                self.assertTrue(panel.Runner().snapshot()['required'])
                self.assertFalse(r.maintain())
                (root/'login-required').unlink()
                job.wait.return_value = 1
                r.finish(job, 120)
                self.assertTrue(panel.Runner().snapshot()['failed'])
                r.status = 'login'
                (root/'last-session').write_text('now')
                self.assertEqual(r.snapshot()['status'], 'collecting')
                self.assertFalse(r.snapshot()['viewer'])
                job.wait.return_value = 0
                r.finish(job, 120)
                self.assertFalse(panel.Runner().snapshot()['failed'])
                self.assertIn('--check-session', panel.collector_command(True, True))
                self.assertNotIn('--check-session', panel.collector_command(True))

    def test_cross_origin_and_plain_get_cannot_start_the_browser(self):
        for origin in (None, 'http://192.0.2.40:8088', 'null', 'https://example.org'):
            headers = {'X-PureVPN-Action': '1'}
            if origin is not None:
                headers['Origin'] = origin
            self.assertEqual(self.request('POST', '/actions/login', headers)[0], 403)
        self.assertEqual(self.request('GET', '/actions/login')[0], 404)
        self.server.runner.start.assert_not_called()

    def test_membership_private_no_echo_and_forget(self):
        root = Path(self.folder.name)
        with patch.object(panel,'STATE',root),patch.object(panel,'PROFILE',root/'browser'),patch.object(panel,'CATALOG',root/'nodes.json'):
            self.server.runner = panel.Runner()
            headers={'Origin':panel.PORTAL,'X-PureVPN-Action':'1','Content-Type':'application/json'}
            data=b'{"email":"fixture@example.org","password":"test-sensitive-value"}'
            def send(body, expected):
                c=UnixHTTP(self.endpoint)
                try:
                    c.request('POST','/actions/member',body,headers)
                    response=c.getresponse()
                    self.assertEqual(response.status,expected)
                    self.assertNotIn(b'test-sensitive-value',response.read())
                finally:
                    c.close()
            headers['Origin']='https://invalid.example'
            send(data,403)
            self.assertFalse((root/'membership.json').exists())
            headers['Origin']=panel.PORTAL
            send(data,204)
            self.assertEqual((root/'membership.json').stat().st_mode&0o777,0o600)
            state=self.server.runner.snapshot()
            self.assertTrue(state['saved'])
            self.assertNotIn('test-sensitive-value',str(state))
            send(b'{"erase":true}',204)
            self.assertFalse((root/'membership.json').exists())

    def test_login_mints_secure_cookie_and_wrong_view_token_is_rejected(self):
        status, cookie = self.request('POST', '/actions/login', {'Origin': panel.PORTAL, 'X-PureVPN-Action': '1', 'Content-Length': '0'})
        self.assertEqual(status, 202)
        self.assertIn('__Secure-purevpn-view=only-in-verified-cookie; Path=/purevpn/;', cookie)
        self.assertIn('Secure; HttpOnly; SameSite=Strict', cookie)
        self.server.runner.start.assert_called_once_with('login')
        self.server.runner.valid_viewer.return_value = False
        self.assertEqual(self.request('GET', '/view-authorize', {'Cookie': '__Secure-purevpn-view=wrong', 'Origin': panel.PORTAL})[0], 403)
        self.server.runner.valid_viewer.assert_called_once_with('wrong')


if __name__ == '__main__':
    unittest.main()
